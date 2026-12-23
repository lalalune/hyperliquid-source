# RE-004 #3913 FeeRateMapSerde writers with inline binary64 encoding

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a1954ab5b0. Can the [fixed array model](../RE-004-fees-rate-array-rmp/)
also reproduce the two writers that call write_marker directly?

## Evidence

Change types: non-ui

Proof of change: The [raw compiler output](bodies.bin) and [records](census.json)
cover complete ELF virtual address ranges from .eh_frame and the corresponding
post-ThinLTO STT_FUNC sections. Both are vendored-crates windows. Each has
exactly one matching FDE start under its own field mask. No twin or helper
credit and no identity gate change.

| Range | FDE | Direct sites | Raw equal | Fields | Equal outside fields |
|---|---|---:|---:|---:|---:|
| 0x419fe50..0x41a0372 | 0xe7a7bc | 5 | 1255/1314 | 18 | 1242/1242 |
| 0x41a6090..0x41a6354 | 0xe7ab14 | 4 | 668/708 | 12 | 660/660 |

Test results: [Static comparison](offline.log). Two separate builds agree
on both bodies, all fields, eight placed helper bodies and the one remaining
helper mismatch. Omitting the inline hint gives 384 and 692 bytes. Moving
any of the 30 bindings by one, shifting either start by one in either
direction or changing any single target bit (16,176 trials) breaks equality.

Runtime logs: [Rust replay](tests.log) reuses the prior 702-case
[wire test](../RE-004-fees-rate-array-rmp/checks.rs) with the altered dependency
in this build. It covers owned and borrowed buffers of requested capacity
0 through 38, three byte modes, exceptional binary64 inputs, reordered and
short arrays and the reserved name error. Only the independent test runs.

## Observations and interpretation

Direct E8 scan and decoding from the parent FDE starts identifies the
15-byte name FeeRateMapSerde at 0x79d4bf at all nine sites. The borrowed
callers are 0x36a3bf0, 0x36a44d0, 0x3c1b380 and 0x3c1dc70. The owned callers
are 0x36a38a0, 0x3c1b670 and 0x3c1d2e0. The records give all setup bytes.
Each writer checks for _ExtStruct and references the 21-byte error
"expected i8 and bytes" at 0x7c65f7. The observed names bypass that branch.

At 0x419fe98 serializer byte +12 selects whether the first word loads
before or after the array header call. Both calls pass length four to
0x3d50270. The marker calls at 0x41a0136 and 0x41a01b6 reach 0x3d4f5f0.
The owned instance tests byte +28 at 0x41a60d7 and stores 0x94 inline.
The first two 0xcb payloads use inline swaps and stores. The third payload
passes a swapped eight-byte stack slot to 0x3d984d0 at 0x41a61c5. For
the last word, 0x41a61d6 calls 0x3d4f580 with marker 0xcb. A nonzero
return propagates an error. Success calls 0x3d984d0 and then 0x41d4150.

[build.sh](build.sh) copies the licensed vendored rmp 0.8.14 into work/
and adds only #[inline] to write_f64. The unchanged [array source](../RE-004-fees-rate-array-rmp/rates.rs)
uses the [locked reserve-accumulator harness](../RE-008-node115-reserve-accumulator-serialize/harness/)
for serde 1.0.229, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0.
The build identifies 0x3d984d0 as Vec::extend_from_slice and the two
marker calls as specializations of write_marker. This is a reproducible
inlining hypothesis. The original source attributes and dependency versions
remain unknown.

The writer fields are four-byte PLT32 calls and one PC32 error literal per
writer with addend -4. The verifier checks the full target after placing
each operand in a scratch buffer. It also binds 32 helper fields including
GOT references. The two paths yield different symbol suffixes and CIE
distances. The cross-build check ignores only the Rust hash, LLVM suffix,
anonymous literal hash and four-byte object CIE pointer. It retains both
sets in census.json and validates symbol roles and CFI independently.
Tuple-end LSDA bytes and CFI after the LSDA reference agree up to trailing
DW_CFA_nop padding. No vtable fields occur in the two writers.

The local header writer is 735 bytes against 713 at 0x3d50270.
The separate [linked encoder](../RE-002-node115-rmp-encode-link/) at file
offset 16791 in linked-code.bin checks against the full target. Closing
the build-local difference, transitive helper calls, GOT contents, personality
and global placement remains open. Next isolate the header writer's
growth path and compare its call to Marker::to_u8.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, Rust 1.95.0
(59807616e), opt-level 3, checked overflow, ThinLTO, save-temps, seven final
codegen units, LLVM import-instr-limit 75. From the repository root run

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-inline-rate-array
bash "$p/build.sh"
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
bash "$p/test.sh" | sed '/^$/d' | diff -u "$p/tests.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Regenerate with census.py --write, register.py and make catalogue.
