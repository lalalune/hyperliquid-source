# RE-011: the three user checks of the node #115 CoreWriter parser, run as real code

- Component ID: `evm` (issue #3918; replaces the three stubs of `RE-011-i3918-corewriter-parser-emulation`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission; no reference source is copied.
- Claim status: observation (interpreted outcomes and cited instructions; context offsets traced through the two
  callers) plus inference (the field names come from `RE-009-state-encoder-layout-115`, which names the same
  `Exchange` offsets from the state encoder).
- Scope included: `0x38c01c4..0x38c02d9` of the parser `0x38bf120`, run with the parser and its callees as in
  round 1, but with the checks `0x3bf1e20` (multi-sig lookup, both forms; its deque search `0x4554610`),
  `0x46dc450` (user-state lookup, its 0- and 1-entry paths) and `0x3cb1c20` (vault membership, both forms; its
  deque search `0x4553090`) and the built-action drop `0x38f74f0` run as real code.
- Scope excluded: the hashed path of `0x46dc450` for two or more users (`0x4717440`, `0x3ed26e0`); the lazy
  accessor `0x1560a40` (GOT `0x64e0b20`) called before the drop on the first two refusals: its two return
  registers are discarded, so it is stubbed as already initialised. No byte window is added and no gate changes.
  The binary is never executed.

## Evidence

**What the context fields are.** `0x2c71250` builds a 0x60-byte context at `rsp+0x138` from `Exchange` (`r14`)
(`0x2c712c0..0x2c71310`): `+0x28 = r14+0xa18`, `+0x38 = r14+0x968`, `+0x40 = r14+0x4018`, `+0x58 = byte
r14+0xb9a`, among others. It passes the context to the block builder `0x29a6b90` in `rcx` (`0x2c7132e`,
`0x2c71336`). The builder copies all 0x60 bytes to `rsp+0x280` (`0x29a6cfb..0x29a6d3a`) and passes that copy to
the parser as `rsi` (`0x29a85b7`). `RE-009-state-encoder-layout-115` names these offsets: `+0x968`
`exchange.locus.ust`, `+0xa18` `exchange.locus.vlt`, `+0xb9a` `exchange.locus.chn` (the chain byte that round 2
found at `ctx+0x58`), `+0x4018` `exchange.multi_sig_tracker`.

**The checks (`0x38c01c4..0x38c0245`).** The user is topic 1 (`rsp+0x1e0`):

1. `0x3bf1e20(ctx+0x40, &user)`, through GOT `0x64e7a30` at `0x38c01ea`. A non-null row pointer goes to
   `0x38c02c6` (`test rax, rax; jne`).
2. `0x46dc450(ctx+0x38, &user)` at `0x38c0205`. `al == 0` goes to `0x38c02c6`.
3. `0x3cb1c20(ctx+0x28, &user)` at `0x38c023e`. `al != 0` goes to `0x38c02cc`.

`0x38c02c6` calls `0x1560a40` and falls into `0x38c02cc`. That block drops the built `Action` (`0x38f74f0`) and
leaves through `jmp 0x38bf364` without pushing. If all three checks pass, the element is pushed (`0x38c02bc`).

**Map layouts used, from the callee code:**

| Map | `BTreeMap` form | Sorted `VecDeque` form |
| --- | --- | --- |
| `multi_sig_tracker` (`0x3bf1e20`) | niche `+0 = 0x8000000000000000`, root `+8`, height `+0x10`; keys at node `+0x168`, len u16 `+0x246`, edges `+0x248`, 0x20-byte values from node `+0` | 0x38-byte rows, key at `+0` |
| `locus.vlt` (`0x3cb1c20`) | keys at node `+0x7f0`, len `+0x8ce` | 0xd0-byte rows |
| `locus.ust` (`0x46dc450`) | not used: an indexed map. `len +0x10`; with one entry it compares the key at `[+8]+0x48`; two or more are hashed | |

**Cases (`gate.tsv`, 118).** Seven actions (ids 1, 2, 4, 6, 9, 13 and 17) are each run under all 8 combinations
of the three conditions (multi-sig member, user state present, vault), and each combination under both map forms
(112 rows). Six extra rows cover a known user that is a different key, empty maps of both forms, a tracker or
vault set holding only another address, and a truncated payload.

Result: 18 pushed, 100 dropped. Only "not multi-sig, has user state, not a vault" pushes. The checks run in the
order 1, 2, 3 and stop at the first refusal; `checks_reached` records the path through `0x3bf1e20`, `0x46dc450`,
`0x3cb1c20` and `0x38f74f0`.

**Mutation controls.** Each control flips one target branch byte, and each changes both listed outcomes:

| Byte | Patch | Check flipped |
| --- | --- | --- |
| `0x38c01f3` | `85 -> 84` | 1 |
| `0x38c020d` | `84 -> 85` | 2 |
| `0x38c0246` | `85 -> 84` | 3 |

## Reproduce

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-corewriter-user-gate && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-corewriter-user-gate/gate.py      # ~12 s; compares with gate.tsv
(cd src/evm && cargo +1.95.0 test --offline --locked --test core_writer_user_gate_115)
```

`gate.py` reuses the round-1 harness module by path for the frame helpers and constants. It fails on a halt, on
a model mismatch, on a difference from `gate.tsv`, or on an undetected control. `offline.log` holds the commands
and output.

## Implementation and comparison

`src/evm/src/core_writer_gate.rs` (new, MIT) adds `CoreWriterUserState` (the three lookups),
`core_writer_user_gate` (the checks in #115 order) and `CoreWriterUserRefusal`.
`src/evm/tests/core_writer_user_gate_115.rs` replays the 112 combination rows of `gate.tsv`. It requires the
push or drop outcome and the reached-check path to be equal. Three model mutations make it fail: check order
swapped, the user-state test inverted, and the vault check removed (`offline.log`).

## Limitations

- The hashed `locus.ust` path and real `Exchange` contents are not exercised. Which addresses a live node holds
  in these maps is not established.
- The parser's other outputs are unchanged from round 1, and nothing is claimed about byte identity.
