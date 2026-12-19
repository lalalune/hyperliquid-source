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
  `0x46dc450` (user-state lookup, all three paths: none, one entry, and the hashed path through `0x4717440`,
  `0x45927a0` and `0x3ed26e0`) and `0x3cb1c20` (vault membership, both forms; its deque search `0x4553090`) and
  the built-action drop `0x38f74f0` run as real code. `hashed.py` also runs `0x46dc450`, `0x4717440` and
  `0x3ed26e0` on their own over 380 lookups and 24 hasher vectors.
- Scope excluded: the lazy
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
| `locus.ust` (`0x46dc450`) | not used: an index map (next section) | |

**The hashed `locus.ust` path (`hashed.py`, `hashed.tsv`, `hashes.tsv`).** What the code reads:

- `0x46dc450` (FDE `0x46dc450..0x46dc4cf`): `len = [map+0x10]`. Zero returns false (`0x46dc457`). One compares
  the 20 user bytes with the key at `[map+8]+0x48` (`0x46dc45f..0x46dc48b`). Two or more (`0x46dc45d`) call
  `0x4717440([map+0x38], [map+0x40], user)` and `0x3ed26e0(map, hash, user)`, and return `rax == 1`.
- `0x4717440` (FDE `..0x47175ab`) seeds the four SipHash words from the keys and the constants
  `0x736f6d6570736575`, `0x646f72616e646f6d`, `0x6c7967656e657261`, `0x7465646279746573`, calls the write
  `0x45927a0` once with length `0x14` (`0x47174ac`; no length prefix), then runs one compression round and three
  finalisation rounds (`0x47174b9..0x47175a3`): SipHash-1-3, the hasher of Rust std's `RandomState`. All 24
  vectors (4 key pairs x 6 users) equal an independent SipHash-1-3, and with keys `(0, 0)` equal std's
  `DefaultHasher::new()` (Rust test).
- `0x3ed26e0` (FDE `..0x3ed2802`): entries pointer `+8`, entries length `+0x10`, control bytes `+0x18`, bucket
  mask `+0x20`. Tag `hash >> 57` broadcast over 16 bytes (`0x3ed26f2..0x3ed270b`); groups of 16 control bytes read
  from `hash & mask`, advanced by a stride that grows by 16 each step (`0x3ed27b2`, `0x3ed27b6`); tag matches tried
  lowest first (`tzcnt`); the entry index is the `usize` at `ctrl - 8*(bucket+1)` (`0x3ed274f`), bounds-checked
  against the entries length (`0x3ed2753`, panic via GOT `0x64df620`); entries are 0x60 bytes (`0x3ed2761`) and
  the key compare is 16 bytes at `+0x48` and 4 at `+0x58` (`0x3ed2769..0x3ed2793`). Only a group holding an
  empty byte `0xff` stops the probe (`0x3ed27a0..0x3ed27aa`); returns `rax = 1, rdx = index` or `rax = 0`.

That is the lookup of an index map (entries vector plus a table of entry indices) keyed by the 20-byte address with
std's keyed SipHash-1-3. No entry bytes other than the key are read: every entry is filled with `0x5a` around the key
and a hash at `+0x40` (where index maps usually keep it), and zeroing that hash in one case does not change the
outcome. The map memory is built by `hashed.py` (insertion in the same probe order; removals leave `0x80` and
swap-remove the entry). Shapes: 4 hasher key pairs x 5 sizes (4 to 32 buckets, 2 to 28 users), a 20-user cluster
in 32 buckets and a 40-user cluster in 64 (starts at buckets 0..3), the 32-bucket cluster after five removals, and
12 users in 16 buckets with two crafted absent users that share a present user's probe start and tag and differ
only in bytes 16..20 or only in bytes 0..2. Every present user is looked up, plus absent ones.

Result: 380 lookups, 304 true and 76 false, all equal to the model; for each, `0x3ed26e0` run directly returns
the model's entry index. Paths covered: 28 found past the first group, 5 of them in the third group read; 16
absent after more than one group; 18 tag matches on another user; 2 found past a removed (`0x80`) byte. An index
slot naming entry 7 of 7 panics through `0x64df620`. Through the whole parser (`gate.tsv`), three rows with two
or three users take `0x46dc450>0x4717440>0x3ed26e0`: a known user is pushed, an unknown one is dropped.

| Byte | Patch | Effect, each changes both listed outcomes |
| --- | --- | --- |
| `0x46dc45d` | `75 -> 74` | maps of two or more users take the one-entry compare |
| `0x3ed27aa` | `75 -> 74` | the stop on an empty byte is inverted |
| `0x3ed279a` | `75 -> 74` | a key mismatch is taken as a match |
| `0x4717449` | `75 -> 76` | SipHash constant `v0` changed |
| `0x3ed27b5` | `10 -> 00` | the stride no longer grows |

**Every form of `multi_sig_tracker` and `locus.vlt` (`forms.py`, `forms.tsv`).** `gate.py` uses one B-tree leaf
(height 0) and ring buffers with head 0. `forms.py` runs `0x3bf1e20` and `0x3cb1c20` with their searches
`0x4554610` and `0x4553090` as real code (only the `memcmp` import, GOT `0x64dfb50`, is served) on deeper forms:

- B-tree (first word `0x8000000000000000`; root `+8`, height `+0x10`). In a node the keys are scanned in order
  with `memcmp` (20 bytes). A match ends the search. Otherwise the search descends through edge `[node+0x248+8*i]`
  for `multi_sig_tracker` (`0x3bf1ee8`) or `[node+0x8d0+8*i]` for `locus.vlt` (`0x3cb1cd0`), where `i` is the
  number of smaller keys. Height 0 ends with no match (`0x3bf1edd`, `0x3cb1cc9`).
  Shapes: height 1 with 3 leaves of 5 keys, height 1 with 12 full leaves of 11 keys, height 2 (3 x 3 leaves of 4).
- Ring buffer (first word = capacity; buffer `+8`, head `+0x10`, length `+0x18`). `0x4553090` (0xd0-byte
  rows) and `0x4554610` (the same code shape for 0x38-byte rows: `0x4554633`, `0x4554652`, `0x4554670`) split the
  contents at the wrap, compare the user with `buf[0]` (`0x45530d2`) and binary-search the front or back part.
  `0x3bf1e20` maps the logical index the search returns to `head + index`, minus the capacity when that is not below
  it (`0x3bf1f07..0x3bf1f16`). Shapes: 9 per map (capacity 5 to 32, head 0 to 20, 1 to 29 users), 7 of them
  wrapped.

Every stored key and every gap (below the first key, between keys, after the last) is looked up: 1156 lookups,
283 present and 295 absent per map, all equal to plain membership. For `multi_sig_tracker`, the returned pointer
is the 0x20-byte value of the matched user: `node + 0x20*i` in the B-tree (values from node `+0`), and
`buffer + 0x38*slot + 0x18` in the ring buffer (key at `+0`), where `slot` is the wrapped physical slot. So both
forms keep the same 0x20-byte value per user.

| Byte | Patch | Effect, each changes both listed outcomes |
| --- | --- | --- |
| `0x3bf1eec` | `48 -> 50` | `multi_sig_tracker` edge offset `0x248 -> 0x250` |
| `0x3cb1cd4` | `d0 -> d8` | `locus.vlt` edge offset `0x8d0 -> 0x8d8` |
| `0x3bf1f18` | `43 -> 42` | the wrap `cmovae` of `0x3bf1e20` becomes `cmovb` |
| `0x45530b5` | `43 -> 42` | the head wrap `cmovae` of `0x4553090` becomes `cmovb` |
| `0x3bf1edd` | `72 -> 73` | the stop at height 0 is inverted |

**Cases (`gate.tsv`, 121).** Seven actions (ids 1, 2, 4, 6, 9, 13 and 17) are each run under all 8 combinations
of the three conditions (multi-sig member, user state present, vault), and each combination under both map forms
(112 rows). Six extra rows cover a known user that is a different key, empty maps of both forms, a tracker or
vault set holding only another address, and a truncated payload. Three rows use a hashed `locus.ust` (above).

Result: 20 pushed, 101 dropped. Only "not multi-sig, has user state, not a vault" pushes. The checks run in the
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
python3 -B research/work-items/RE-011-i3918-corewriter-user-gate/hashed.py    # ~10 s; compares with hashed.tsv, hashes.tsv
python3 -B research/work-items/RE-011-i3918-corewriter-user-gate/forms.py     # ~3 s; compares with forms.tsv
(cd src/evm && cargo +1.95.0 test --offline --locked --test core_writer_user_gate_115 --test core_writer_ust_hashed_115)
```

`gate.py` reuses the round-1 harness module by path for the frame helpers and constants, and `hashed.py` to
build hashed maps. `hashed.py` fails on a hasher or lookup difference from its model, on a path class with no case,
on a difference from its tables, or on an undetected control. `forms.py` fails on a difference from membership
(or from the expected value pointer), from `forms.tsv`, or on an undetected control. It fails on a halt, on
a model mismatch, on a difference from `gate.tsv`, or on an undetected control. `offline.log` holds the commands
and output.

## Implementation and comparison

`src/evm/src/core_writer_gate.rs` (new, MIT) adds `CoreWriterUserState` (the three lookups),
`core_writer_user_gate` (the checks in #115 order) and `CoreWriterUserRefusal`.
`src/evm/tests/core_writer_user_gate_115.rs` replays the 112 combination rows of `gate.tsv`. It requires the
push or drop outcome and the reached-check path to be equal. Three model mutations make it fail: check order
swapped, the user-state test inverted, and the vault check removed (`offline.log`).

The same file adds `sip13` (SipHash-1-3, keyed) and `UserStateIndex` (`find`, `contains`), the #115 lookup of
`0x46dc450`. `src/evm/tests/core_writer_ust_hashed_115.rs` replays `hashes.tsv` (and checks the `(0, 0)` rows
against std's `DefaultHasher`) and every `hashed.tsv` row, requiring the same outcome and entry index. Four model
mutations make it fail: a removed byte stops the probe, only 16 key bytes compared, two compression rounds per
word, and a fixed stride (`offline.log`).

## Limitations

- Real `Exchange` contents are not exercised; the hashed tables are built here, not read from a node. The map's
  insertion and growth code (and so the bucket counts a node would use) is not examined, only lookup. Which
  addresses a live node holds in these maps is not established. The value type of the 0x60-byte entries is not
  identified.
- The parser's other outputs are unchanged from round 1, and nothing is claimed about byte identity.
