# RE-010 · Handlers that select a single admission key

The input is the Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs. This is a static comparison of handler
wrappers in the central router's 92-entry table.

## Which key reaches the shared checks?

| Indices | Selected key | User passed to final call | Functions | Bytes each |
| --- | --- | --- | ---: | ---: |
| 7, 13, 42, 44, 48, 51 | Dex(0) | 20-byte copy | 6 | 1,245 |
| 10, 32, 59 | Dex(0) | Borrowed | 3 | 1,213 |
| 79, 88 | Outcome | 20-byte copy | 2 | 1,230 |

These functions check both the original and effective address against prior
keys. The override bypasses the alias lookup only. A prior-key hit returns
`0x120`. On the continuing path each initializes a set and calls `0x243d590`
once with a 16-byte key. For the first two groups the discriminant is 2 and
the following word is zero. For the third it is 5 with no payload store.
The names Dex and Outcome are interpretations consistent with the comparison
order and the selector in `src/action-dispatch`.

The first check at `0x2c202b0` borrows the set. The second at `0x2c206b0`
takes it by value with a zero flag. Both use the effective user. On success
the sink receives the original user. Its direct address is checked against
the inner-switch call independently traced in
`RE-010-node115-dispatch-switches/arms.tsv`. Four indices (32, 48, 51 and 59)
call `0x242a8d0` on the second cleanup path where the rest call `0x2474630`.
The two cleanup targets remain distinct in the binding records.

## Comparison

Eleven disjoint .eh_frame FDEs are compared with three complete compiled
STT_FUNC sections. Across these 11 windows, 0 are raw-equal, 11 match after
accounting for relocations and 0 are unmatched. The raw count is
12,855/13,569 bytes. All 12,821 non-relocation bytes agree. The only masks
are 17 actual four-byte ELF operands per window, with addend -4 and kinds
PC32, PLT32 or GOTPCREL. The other 748 bytes are checked separately as
references. No padding, instruction relaxation or target byte insertion
is used. `records.json` retains the raw difference offsets, ordered symbol
records, linked operands and SHA-256 values for each body. `rebuilt.hex`
stores each of the three unlinked Rust bodies once.

The implementation in `handlers.rs` uses a real BTreeSet insertion. It
keeps the fallible conversion from selector result to action error. A
simplified conversion gave stack size `0x118` instead of `0x138`, changing
two non-relocation bytes in every wrapper. This is a corruption control.

The comparison reuses the MIT harness in
`RE-010-node115-action-dispatch-logic-byte-matches/harness`. The verifier
takes its types, alias and check signatures, allocator and call boundaries
before the old zero-key entry points, substitutes the typed set for its
auxiliary map, and appends the three new roots. The construction is explicit
in `sources()` and its inputs and resulting source are hash-pinned.
The start of each handler comes from the original central table packet.
The standalone source and STT_FUNC sections are generated under ignored
`work/`. The locked workspace supplies indexmap 2.5.0, tikv-jemallocator 0.6.0
and the local equality crate. The prior packet's license inventory applies.

This verifies wrapper code and each linked operand's destination or slot.
The stand-in hash, checks and sinks are opaque call boundaries. Callee body
identity, data beyond the checked references, runtime state, exception tables
and whole-module identity are outside the result. These 11 handler FDEs are
additional to the earlier 19. The complete module identity gate remains open.

## Reproduce offline

The default verification uses the recorded object sections and checks all
inputs. The rebuild compiles the original locked workspace dependencies and
then uses rustc 1.95.0 with ThinLTO, 16 codegen units, optimization level 3
and overflow checks. With a dedicated directory of those dependencies already
built, pass `--deps path/to/release/deps` to rebuild the three roots directly.
Only `--write` regenerates the stored comparison.

```sh
python3 research/work-items/RE-010-node115-single-key-handlers/verify.py
python3 research/work-items/RE-010-node115-single-key-handlers/verify.py --rebuild
python3 -m unittest -v tests.test_action_dispatch_single_key_115
(cd research/work-items/RE-010-node115-single-key-handlers && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: See `validation.txt` for the Linux x86-64 working tree based
on `043140db1f03cf49f10d462436a5f385ad28abb3`. Two local sets of locked
release dependencies were used for the rebuilds.

Proof of change: The verifier resolves all 187 linked operands and reproduces
the full wrapper bodies. The tests change the stack allocation, each of
seven reference fields per handler and the insertion symbol.

Runtime logs: `validation.txt` records both rebuilds and negative controls.
The captured node was never run.
