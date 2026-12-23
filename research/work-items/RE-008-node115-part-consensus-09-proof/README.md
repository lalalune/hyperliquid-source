# RE-008 #3926 · Certificate long-sort scratch and failure dispatch

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `d3234f7d7819d7d40036faeca0779479bb05edbd` plus the assigned changes in this commit.
The crate has one no_std library using alloc and an integration test using std.
The earlier RE-008-node115-certificate-long-sort packet established stability and described
scratch sizing. Its large-input tests checked normalized rows only. The new functions
in lib.rs expose the native request for a count without materializing rows. The existing
owned merge sort and last-winner compactor remain independent of this model.

## Observations

The verifier authenticates the ELF and reads seven indexed .eh_frame records at their
file offsets. It checks PC-relative starts, spans, complete linear decoding and internal
direct branch destinations. Selected paths use instruction and operand checks plus
R_X86_64_RELATIVE resolution. See offline.log for bytes, addresses and edges.

* QC and TC constructors bypass sorting below two, use insertion through 20 and call
  through 0x64e88d8 / 0x64e88e0 at 21. Both paths rejoin before compaction.
* At 0x4f39140 and 0x4f3ada0, RCX receives n minus floor(n/2). Unsigned conditional
  moves select the larger of this value and the capped count, then enforce 48 rows.
  QC scales by 32 then three, TC by 104. R8B receives input count below 65 before
  calls to 0x4fab020 / 0x4fa2c00. RCX then holds scratch rows.
* Above the RCX limit the wrappers pass zero in EDI to 0x141e264 through 0x64df498.
  A null return from 0x6355830 instead selects EDI=8. Both pass the computed size in
  RSI. Zero leads to 0x141e280 referencing “capacity overflow” at 0x456d73.
  Nonzero leads to 0x141e251 which swaps size and alignment before calling 0x5c827a0.

## Interpretation and limits

The 8,000,000-byte soft cap stops limiting growth at 166,667 QC inputs
(8,000,064 bytes) and 153,847 TC inputs (8,000,096 bytes). The eager flag uses
input count even if compaction will retain fewer than 65 keys. The guard constants
equal floor(i64::MAX / stride). The minimum and capped counts are below these limits,
so checking final rows in Rust is equivalent to checking RCX before allocation.
For allowed requests bytes are positive, excluding the zero-size branch. Extreme
counts test arithmetic only, outside valid slice construction. CapacityOverflow
models the branch without returning the wrapped size. Allocation failure is traced
statically only. Allocator internals, unwinding, actual resource usage, quorum and
certificate validity remain outside scope. No target execution, normalization masks,
new byte matches or gate changes. Foundation already registers both wrappers
(node115-w20-sysroot-mono-4f39140 and 4f3ada0) and node115-std-141e264.

## Evidence

Change types: non-ui

Test results: 9 integration tests passed. The probe compiles the real library with
rustc +1.95.0 -O. A piecewise oracle derived from checked compare/select blocks
compares every count through twice each cap plus three, seven points around each
overflow boundary and u64::MAX. QC 166,678 and TC 153,858 comparisons passed.
The initial verifier had an incorrect literal displacement transcription, corrected
to RIP minus 0xfc7518 against the original ELF.

Proof of change: Each independent in-memory corruption changes the eager CMP
immediate from 65 to 64 after authentication. Re-decoding and comparing the mutant
against the unchanged Rust results yields exactly one disagreement per kind at 64.

Runtime logs: cargo.log and offline.log. From repository root run

```sh
p=research/work-items/RE-008-node115-part-consensus-09-proof
s=src/node115-certificate-long-sort
CARGO_TARGET_DIR=$PWD/work/09target cargo +1.95.0 test -j2 --offline --locked --manifest-path $s/Cargo.toml
rustfmt +1.95.0 --edition 2024 --check $s/lib.rs $s/tests/contract.rs $p/probe.rs
python3 $p/verify.py > work/09replay
diff -u $p/offline.log work/09replay
(cd $p && sha256sum -c MANIFEST.sha256)
```

Initial make doctor and make verify passed at b63d786729 before Boat auto-sync.
A later upstream sync failed on missing LFS object 20c23ae5 for the unrelated
RE-001 function owners packet. Validation above is isolated to the assigned files.
