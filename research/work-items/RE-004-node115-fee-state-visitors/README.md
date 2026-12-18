RE-004 (#3913): UserFeeState sequence visitor (3 windows, 2,847 B relocation-qualified)
=========================================================================

Status: matches outside relocation fields for three new #115 windows (one body). No gate flip.

Observations (offline.log)
- 0x1810b60, 0x2f95c80, 0x47e8480 (949 B each) are the serde-derived visit_seq of the per-user fee state
  {r: FeeRateMap, b: Boms, t: Option<FeeTrial>, s: f64}, every field defaulted. They read the elements of a
  byte sequence: r through FeeRateMap::deserialize (0x2766800 and copies), b and t through visitors that only
  produce the "invalid type" error, and s as the byte converted to f64. Their only callers are
  rmp_serde::Deserializer::any_inner monomorphizations (0x1a75ac0, 0x30673b0, 0x4a06570).
- The same build also reproduces rmp_serde deserialize_option for OptionVisitor<FeeTrial> (280 B) at
  0x22a3100, 0x451b950 and 0x4d44870. Those were registered first by serde-family-b and are not claimed here.
- The same harness build also reproduces the ExtraAgent visit_seq (808 B) at 0x180df90, 0x2f92f70 and
  0x47e58b0. Those three windows were registered first by harness-rematch-03 and are not claimed here.
- harness/ is the harness of RE-008-alt-exchange-book-rmp with two type corrections in l/src/exch.rs:
  FeeRateMap holds [f64; 4] and derives Default, and FeeTrial.b, FeeTrial.n and UserFeeState.r are a
  defaulted FeeRateMap instead of Option<FeeRateMap>. The target layout needs both: FeeTrial takes 72 bytes
  of the result, and the zero default of r is written to memory on both empty-sequence paths.
- Operands are checked by census.py operand_check (direct calls to FDE starts with equal helper bodies,
  GOT slots, .rodata and .data.rel.ro referents); census.py verify flips a byte in every window.

Negative control (offline.log): FeeRateMap with four named f64 fields gives another visit_seq size.
Earlier steps of this run, not in the log: Option<FeeRateMap> fields gave 874 B, and a container-level
default attribute with the array map gave 940 B.

Ownership: UserFeeState is per-user fee state (fees). The meaning of Boms and of the byte-sequence
decoding path is not recovered.

Reproduce from the repository root:
    export CARGO_TARGET_DIR=$PWD/work/target-fee-state RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
    (cd research/work-items/RE-004-node115-fee-state-visitors/harness && cargo +1.95.0 build --release --offline --locked)
    python3 research/work-items/RE-004-node115-fee-state-visitors/select.py --rebuild $CARGO_TARGET_DIR/release/deps
    bash research/work-items/RE-004-node115-fee-state-visitors/negative.sh
Replay without a build: python3 research/work-items/RE-004-node115-fee-state-visitors/select.py
New code is MIT.
