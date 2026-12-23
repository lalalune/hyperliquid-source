# RE-008 #11389: rmp-serde `any_num` for the private quantity visitors

Linux x86-64 hl-node #115 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The node was read, never executed.

## Question

Fifteen complete FDEs of 703, 760 and 896 bytes had no window. Each is
`rmp_serde::decode::any_num` (rmp-serde 1.3.0) for one visitor. Which visitor is it, and what source
gives these bodies?

## Observations (offline.log)

* Each body calls one to three 69-byte error helpers that the
  [RE-004 formatter packet](../RE-004-i3908-assets-priv-qty-serde-errors/) already matched. The Rust 1.95 format
  template that each helper loads names the type (`invalid value {} for NtlPriv when visiting i64`, ...).
  `census.py` reads that template from the capture for every record and requires it to name the visitor of
  the compiled instance.
* 760 B: NtlPriv (5), SzPriv (2), BigNtlPriv, WeiPriv. 703 B: NtliPriv (3), SziPriv. 896 B: PxPriv (3).
* #115 reaches these bodies only through GOT slots (`call qword ptr [rip+slot]`), from the matched
  `deserialize_newtype_struct` readers of the public newtypes (for example 0x17d4770, `alt-decode2`).
  The harness of [RE-008-alt-staking-decoders](../RE-008-alt-staking-decoders/) reproduces that call form, so
  this packet starts from a copy of it (`harness/`).
* With that harness as it was, the NtlPriv instance is 708 B: its error helper writes into the return slot.
  In #115 the helper result goes to a stack temporary, the caller tests for the `Ok` tag 9 and copies the error
  field by field. That is what `let v = u64::try_from(v).or_else(|_| Err(E::custom(format!(..))))?; Ok(P(v))`
  compiles to; `.or_else(..).map(P)` gives 741 B (tag test, but a two-`movups` copy). These variants were
  observed in this session and are listed at the end of offline.log; only the final source is committed.
* Result: 15 functions, 11,580 bytes, equal outside their relocation fields; 11,221 bytes raw-equal.
  3 distinct compiled bodies (the four unsigned instances compile to the same bytes). Two clean builds agree.
* 81 calls; every callee of the compiled instance that the build also contains matches the target callee
  (`callees_matching_this_build` 81). The default `visit_f32`, `visit_f64`, `visit_unit` and `visit_bool`
  callees are separate copies per codegen unit in #115 (69 targets, each a complete FDE start), so the
  one-name-one-function rule of the census is replaced by that start check for v0 generic names.

## Source

`harness/l/src/lib.rs`: `unsigned_qty!` (WeiPriv, SzPriv, NtlPriv, BigNtlPriv) now uses the `or_else(..)?`
form in `visit_i64`; the added `signed_qty!` (NtliPriv, SziPriv) does the same for `visit_u64` with
`i64::try_from`; `PxPriv` wraps `NonZeroU64`: `visit_u64` rejects zero, `visit_i64` first converts to an
intermediate `u64` (message `converting to intermediate u64 when visiting i64`), then rejects zero
(message `when visiting i64`, formatting the intermediate `u64`; that helper loads the same Display slot as
the `u64` helpers).

## Inference and limits

* The visitors are first-party (assets, `l1/src/qtys`); `any_num` is published rmp-serde code. The windows are
  tagged component `foundation`, dependency `vendored-crates`, like the 1,244 other `any_num` windows.
* Why one visitor has several instances in #115 (five NtlPriv bodies, each with its own `visit_f32` copy) is not
  established: distinct visitor types with the same message, or per-unit copies. The bytes do not depend on it.
* Relocation fields stay masked; call targets are checked as complete FDE starts.
* No gate changes.

## Reproduce

```
research/work-items/RE-008-p15-priv-qty-any-num/build.sh $TMPDIR/pqA
research/work-items/RE-008-p15-priv-qty-any-num/build.sh $TMPDIR/pqB
python3 research/work-items/RE-008-p15-priv-qty-any-num/census.py --write $TMPDIR/pqA $TMPDIR/pqB
python3 research/work-items/RE-008-p15-priv-qty-any-num/census.py
python3 tools/run_tests.py --only tests/test_priv_qty_any_num_p15_115.py
```
