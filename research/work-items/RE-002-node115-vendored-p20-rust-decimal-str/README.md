# RE-002: rust_decimal 1.36.0 string-parser dispatchers of node #115, linked to a rustc 1.95.0 build

- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (read, never executed)
- Owner: dependency `vendored-crates` (rust_decimal 1.36.0, MIT, [license](RUST-DECIMAL-LICENSE-MIT)); component
  `foundation` as for the other rust_decimal windows. No first-party credit.
- Toolchain: rustc 1.95.0, release profile, `RUSTFLAGS="-C overflow-checks=yes"`, locked crates.io set of
  [RE-002-node115-vendor-census/build1](../RE-002-node115-vendor-census/build1/) (see [build.sh](build.sh)).
- Issue: #11389 (vendored-crates part p20)

## Result

14 complete `.eh_frame` FDEs in `0x5c422c0..0x5c43c58`, 531 bytes, are compiled rust_decimal functions:
`str::tail_no_has`, two `str::handle_point` and eleven `str::non_digit_dispatch_u64` const-generic
instances. All non-relocation bytes are equal: 418 raw-equal bytes. The other 113 bytes are the 31 rel32 fields.
Their values are not copied from the target: they keep compiled zeros in `bodies.bin` and are not counted
raw-equal, but each one is checked as a link (below).

Three of the 14 (`0x5c424a0`, `0x5c424f0`, `0x5c43b40`) were registered on main only as differing-callee copies
(`node115-dcopy-*`). This packet replaces those entries with compiled matches and keeps each old entry as
`prior_candidate`. The other 11 were not registered before; two of them (`0x5c439c0`, `0x5c439f0`) are
5-byte tail jumps. `0x5c423d0` and `0x5c42460` (`handle_point`, 98 bytes) link the same way but were
registered meanwhile by `harness-rematch-05`; they stay with that packet and are linked here as registered windows.

## Method

1. `build.sh` builds the locked set and leaves `librust_decimal-*.rlib`.
2. `census.py --write RLIB` reads every function of every object in the rlib with its relocations. For each node
   FDE of `0x5c40000..0x5c48000`, candidates are compiled functions of the same length whose bytes are equal
   outside the compiled relocation fields.
3. Candidates are refined until a fixpoint: every PC-relative field of a candidate must land in the node on an FDE
   whose candidate set holds the compiled callee; a data field must land on bytes equal to the compiled data
   (relocated pointers and the length word after them zeroed); a GOTPCREL field is followed through the node
   RELATIVE dynamic relocation of its slot. A call to a rust_decimal global whose node body this build does not
   reproduce (`error::tail_error`: 110 bytes in the node, 121 here) is accepted only when the node target is a
   registered window whose label names the same symbol path.
4. Several compiled instances can survive for one node function (`equivalent_symbols`). `--write` requires them
   to be byte-identical with identical relocation shapes, so the choice changes no compared byte.
5. Every field of the 14 records is frozen in `census.json`: referent address, link kind, and the compiled
   callee length, field offsets and masked-body digest, or the masked data digest.

Verification (`census.py`, also run by `tests/test_vendored_p20_rdec_115.py`) recomputes each referent from the
node bytes, checks the callee or data digest at the referent, requires each linked callee to be a record of this
packet or a registered window, and runs a negative control per field: the same digest 16 bytes (callee) or 8 bytes
(data) further on must fail. 30 of 30 controls fail as required (the one external link has no digest control).

## Observations, inferences, unknowns

- Observed: the byte equality, the links and the controls above, in [offline.log](offline.log).
- Inferred: the node was built from rust_decimal 1.36.0 with overflow checks, as the earlier rust_decimal windows
  of this region already show.
- Unknown: `0x5c43040` (1,541 bytes, between `handle_full_128` and `handle_separator`) has no candidate in this
  build. It calls the `Result::unwrap` failure path and bounds and overflow panics; its owner is not established.

## Replay

```sh
P=research/work-items/RE-002-node115-vendored-p20-rust-decimal-str
bash $P/build.sh "$TMPDIR/rdec"
python3 $P/census.py --write "$TMPDIR"/rdec/target/release/deps/librust_decimal-*.rlib
python3 tools/run_tests.py --only tests/test_vendored_p20_rdec_115.py
```
