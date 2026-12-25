# RE-019 i3924: spot clearinghouse reply hook 0x2c74c60 (1 window, 476 B, first-party)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **risk**. Static analysis only; the node binary was never run.

## Result

`crate/` (MIT, rustc 1.95.0, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0) rebuilds `0x2c74c60` (476 B): equal to the
node FDE outside its 6 relocation fields (`offline.log`). One destination, the cleanup `drop_in_place` of the result
(`0x2c92f40`), is not proven equal (the harness result type is a stand-in).

## Observations (node bytes)

- Signature `fn(out, recv, who, result: 0x70-byte enum, &Location) -> result`. The Location in `r8` comes from the caller:
  both callers (`0x22e7620`, `0x22e7ad0`, registered under risk, owners.tsv: own-location `l1/src/spot_clearinghouse/cl_trait.rs:626`)
  pass Location `0x642d240` (file length 37, line 626, column 41). So the function is `#[track_caller]`.
- If the result tag (u16 at +0) is `0x1a3`: store 0 to the bool at `recv+0x7bc`; if `who` has tag 1, insert its 20 bytes at +1
  into the `BTreeSet<[u8; 20]>` at `recv+0xb78` (inline search with `memcmp`, then `VacantEntry::insert` `0x26dc590`); then call
  `overflow_event` (GOT slot `0x64e4ea8`, `0x4524e40`) with kind 9. In every case the result is moved to `out`.
- The result drop `0x2c92f40` treats `0x1a3` as dataless and `0x1a2` as a spot payload (`0x2c89630`); other tags go to an
  error drop. So the result is a `Result`-like enum whose error side uses tags 0..0x1a1.

## Inferences and build devices

- `who` is an enum with at least three variants (`cmp 1; jne`); a two-variant `Option` gives `cmp 0; je`.
- The receiver, result and `who` types are `repr(C)` / `repr(u16)` stand-ins with the observed offsets and tags; their real
  names are unknown. The payload type has a drop that can unwind, so the cleanup ends with `panic_in_cleanup` as in the node.
- The callers sit in another module (another codegen unit), so `record` keeps the C return convention (sret pointer in RAX).
  An earlier probe with the callers in the same unit did not set RAX; that build is not part of this packet or its log.
- `overflow_event` is declared `extern "Rust"` with `#[track_caller]` and defined in the `ev` crate, as in RE-004-spot-map-115.

Reproduce: `python3 research/work-items/RE-019-i3924-spot-unit-reply-record/verify.py --build`.
