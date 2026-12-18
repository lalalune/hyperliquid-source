# RE-001 / #11362 / #3929: native counter-field wrapper behind an action-wire lead

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `a644eaae7438d1d1ee5eb8aae04d113d836f6ad3`, coordinator/w16 snapshot. No fetch or network used.
- Scope: new complete Rust reconstruction of ELF VA `0x4e0dbf0..0x4e0dc4b`, with static evidence for its surrounding state-writer family. No shared source, registry, owner table or gate changes.
- Status: complete wrapper comparison under two explicit external-helper contracts; state-family attribution supported, exact generic/source identity open.
- License: independently authored Rust and replay MIT. Target bytes are static evidence, never linked into or executed by the candidate.

## New result and prior work

The owner table snapshot assigns `0x4d95850` to action-wire solely by inventory and propagates that owner to its sole direct child `0x4e0dbf0` by callers. The latter has no registered window in this snapshot. A direct-caller ledger previously called it an orderbook/trigger-order lead (`RE-001-i3925-vaults-owner-ledger/ledger.tsv`); this is not type evidence.

The earlier `RE-009-node115-rmp-locus-ctr-ac-root` packet already documented the containing `Locus.ctr.ac` subtree. That state-tree observation is prior work, not a new claim here. It did not reconstruct or compare this 91-byte native wrapper. This packet supplies that missing comparison, reconstructs its complete control flow, authenticates its caller path afresh, and exposes why the action-wire caller-only lead must not be treated as an established source assignment. No previous packet/source is modified or required by the replay.

## Observations

All addresses are ELF virtual addresses, not file offsets. The replay obtains `.eh_frame` FDE extents directly and checks all five focused bodies against `target-records.json`. Full focused objdump output is retained with trailing whitespace removed; `objdump`'s nearest dynamic-symbol label is unrelated and supplies no Rust name.

- `0x4e0dbf0..0x4e0dc4b`: full 91-byte FDE; sole direct caller `0x4d95c6b` in `0x4d95850..0x4d95d0f`.
- Entry registers are output pointer RDI, serializer pointer RSI, one-byte key pointer RDX, value pointer RCX. The wrapper tests serializer byte `+11` against **zero**, including noncanonical nonzero values.
- On nonzero, it calls `0x57cf860` with serializer, key, length 1. The helper returns a pair in RAX/RDX. Tag 2 continues; every other tag stores `[0x8000000000000000, tag, payload]` at output offsets 0/8/16 and returns.
- Zero flag or tag 2 takes a tail jump to `0x5184a30`, with output/value/serializer in RDI/RSI/RDX. There are no other calls, unwind paths, loops or omitted target instructions in the wrapper.
- The caller supplies its field at `+0x18`, key `t` at VA `0x916818`. The same caller emits `p,m,l,L,M,b,c,s,t`; the first four are words at `+0x30,+0x38,+0x40,+0x48`, three groups start at `+0x50,+0x78,+0xa0`, and `s,t` use the two 24-byte counter/time values at `+0,+0x18`.
- `0x5184a30..0x5184bb8` writes keys `n,t`. Its default test checks word `+0`, date word `+8 == 0xf6401a`, seconds `+12 == 0`, nanos `+16 == 0`. The timestamp encoder remains an external helper; these offsets do not establish a Rust type name.
- The caller's direct callers are `0x52d4f24` and `0x5679462`, validated by a whole-.text E8/E9 scan followed by instruction-boundary decoding of each candidate FDE. In the latter, `0x5679439` loads `ac` at `0x929573`, length 2, immediately before the call to the nine-field writer. Its source family is state counters rather than action-payload encoding, consistent with the prior Locus subtree evidence.

## Ownership inference and limits

The action-wire inventory/caller chain is contradicted by the observed nested counter/time layout and `ac` state context. Exchange/Locus counters are the supported family interpretation, not an instruction-derived exact source path. The owner table itself labels the enclosing `0x5679120` as only an abci registered-claim and leaves the reusable `0x5184a30` unknown because it has callers in several components. We preserve both facts. Do not promote the shared value helper to exchange merely because this caller uses it. No ownership gate or closed component function list is claimed.

## Reproduce and comparison

At repository root, with Python 3, pyelftools, capstone, GNU objdump and installed rustc 1.95.0:

```sh
python3 research/work-items/RE-001-i11362-w16n15-counter-field/replay.py
```

No arguments, Cargo, network, historical git objects, mutable registry hashes, or machine-specific Cargo paths are required. The replay reads the target only as data. `MANIFEST.sha256` authenticates precise packet inputs, including owner-row and function-byte subsets. It never requires the whole owner table or registry to remain unchanged.

Build: `rustc +1.95.0 --edition=2024 -C opt-level=3 -C panic=abort -C relocation-model=static --crate-type=lib --emit=obj candidate.rs`. No dependencies beyond the pinned Rust compiler/sysroot; no fabricated Cargo manifest/lockfile. The code declares two opaque Rust ABI helpers and implements the complete wrapper, without implementing the helper bodies.

Target and candidate are both 91 bytes. They match after normalizing exactly candidate PLT32 relocation operands `[35,39)` (`emit_key`) and `[60,64)` (`emit_value`). Raw bytes differ because target displacements are resolved. The replay independently requires target destinations `0x57cf860` and `0x5184a30`, source relocation type 4, addend -4 and the exact symbol names. Internal branches, all loads/stores, constants, register use and returns are compared without masks. This is a full wrapper match, not whole-node, helper, linker, allocator, or persistent-format equivalence.

The initial default relocation-model build was 93 bytes because both external transfers used GOT indirection. It is an extent mismatch, not a match; `default-relocation-negative.txt` retains its disassembly. Static relocation-model produces the 91-byte comparison above; that choice is an observed way to reproduce the body, not proof of original whole-node build flags.

The independently authored Rust test mocks both helper contracts and tests all 256 flag bytes, seven tag boundaries and four payload boundaries (7,168 cases). It checks argument order/pointers, key length, helper call counts, failure short-circuiting, success payload preservation and output canaries. These tests execute only the reconstruction, never captured code. The comparator rejects 91 one-byte mutations (including separately checked helper destinations) and both shortened/extended bodies.

Two isolated absolute roots contain only this packet and a hardlink to the authenticated artifact. Replay regenerates candidate code at both locations; Python checks copied file digests and compares target/candidate/normalized body hashes independently of any crate hash. Output is retained in `validation.log`. Repeat with `python3 research/work-items/RE-001-i11362-w16n15-counter-field/path-check.py`. Both isolated replays passed.

## Validation and remaining work

`make doctor`: analysis ready, exact rebuild not ready; Ghidra absent. `make reproduce`: passed. `make verify`: blocked by the existing pinned `src/net-utils/src/channel.rs` digest mismatch, before and after this packet. The known `l1_map.rs` baseline is untouched. Full unsharded `make test` was not run per coordinator instruction; the focused replay and Rust ABI test are the tests for this packet. `make catalogue-check` fails with `ValueError: Comparison evidence must be hash-pinned` in the existing registry validation. Exact run output is in `checks.log`. The packet-only replay, two-path check and `git diff --check` pass.

Next question: establish the exact counter/time Rust type and the helper closure before registering this as a typed component implementation. This packet requests no coverage or numerical completion credit.
