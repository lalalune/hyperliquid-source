# RE-004 · How soon can a token annotation be replaced?

Assets, issue #3908. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `84b4ed20aa2b12cb033e664b60b7576e0379f9bd`.
The mapped assets inventory listed this complete function as uncompared.
One new relocation-qualified window. No gate change.

## Reproduce

From the repository root, with the captured ELF materialized, rustc 1.95.0
(LLVM 22.1.2), offline Cargo inputs, Python 3.12 and pyelftools 0.33:

```sh
p=research/work-items/RE-004-token-annotation-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -M intel --start-address=0x3c4a260 --stop-address=0x3c4a57f artifacts/node/115/hl-node
objdump -d -M intel --start-address=0x3d0bff0 --stop-address=0x3d0c0ad artifacts/node/115/hl-node
```

`replay.sh --generate` wrote the initial records. Normal replay requires exact
agreement with both archived files on two separate ThinLTO compilations.
The driver uses the existing locked schedule-request and wire-asset harnesses
for node115-base (including its Sample and cadence implementations), Chrono
0.4.38 and tikv-jemallocator. See replay.sh for all rustc options and
offline.log for hashes and results. Only the authored tests run. No target
execution or independent claim about the complete node build graph.

## Evidence

All code addresses are link-time ELF VAs, file offsets VA minus 4096.
FDE at 0x1244718 covers [0x3c4a260,0x3c4a57f), then one INT3.
Three sampled calls at 0x2c544d9, 0x55c62f9 and 0x55c6449 resolve through
0x64e7cf8 to this body. The first caller also appears in the RE-007
risk-exchange-vaults logic wave 2 packet as the exchange annotation setter.
The prior RE-001-loc-edge study (RE-001-node115-loc-edge-3c4a55d) identifies
the unwrap failure path. The census rechecks the descriptor for
`l1/src/spot_meta.rs` line 125 column 37 and the 0x64df830 slot.

* RDI points at the output, RSI at metadata, RDX is the unsigned index and
  RCX supplies the owned input. At +0x14 the index is checked against
  [RSI+40]. The data pointer at +32 selects a 344-byte row with the
  optional field at +128. A first word of 1<<63 takes the empty path.
* On a present field, 0x3c4a34a reads the incoming three timestamp words
  at +96/+100/+104. The old value at row +224 is advanced by the f64
  86400 at 0x459ac0. The duration call resolves to 0x15ed960. The wide
  nanosecond sum saturates at signed 64-bit MAX before splitting again.
  GOT calls to 0x162a9a0 and 0x16290d0 agree with Chrono time addition
  and date adjustment. Out-of-range or failed addition selects the MAX
  triple at 0x4679d0. The comparison uses signed date, then unsigned
  seconds and fractional nanoseconds. The final branch at 0x3c4a4b4 is
  strictly below. Exactly one day passes. At saturation even MAX to MAX
  passes, covered separately in the tests.
* Failure writes u16 238 followed at +8/+16 by the address 0x7bc26f and
  length 45, drops the incoming value and preserves the existing one.
  Success moves 112 bytes via a temporary, drops an existing value and
  writes u16 418. The invalid index calls unwrap_failed. Unwind cleanup
  drops the input and resumes via the checked PLT stub 0x63f0a50.

## Implementation and comparison

Annotation field names follow the RE-004-node115-token-info-writers
projection. The four owned fields, timestamp and niche fit both the update
and destructor. Untouched row bytes are opaque. Two enum endpoints model
the error range for Result layout. Their meanings and the full error ABI
remain unknown. Copying the incoming timestamp before adding the period
reproduces the early loads. Comparing the borrowed field directly in a
trial with an explicit status enum gave 767 bytes. A Result with its
lowest error discriminant at 238 gave a wrong success tag of 237.

`bodies.bin` contains the unlinked Rust update section. `census.json`
retains the target bytes, ELF extents, raw differences, source relocations
and placements (offset, kind, symbol fragment, address, addend). Of 799
bytes, 746 agree raw and all 743 outside the 14 four-byte operands agree.
Each ELF PC32, PLT32 or GOTPCREL operand is checked with S + A - P and the
entire placed image compared. Destination VAs come from #115. The date
maximum, period and message bytes are independently checked in the object
files. The panic location is target-specific and the local file and line
differ. FDE instruction bytes agree excluding trailing DW_CFA_nop padding.
The 16 LSDA bytes agree. CIE placement and personality linkage remain open.
There is exactly one masked hit among all same-size .text FDEs.

The destructor [0x3d0bff0,0x3d0c0ad) agrees at 169/189 raw and after five
references to the 0x64df4a0 sdallocx slot. The system allocator trial
gave only 157 bytes. The registry already covers the destructor as
node115-rsc-3d0bff0, so it receives no further credit. Nineteen one-byte
corruptions, including every placed operand, must fail. Rust tests exercise
layout, a leap-day boundary down to one nanosecond, preservation on rejection,
saturation and the out-of-range panic. These tests exercise the reconstruction.

This establishes one update function. Caller completeness, transitive helpers,
global data and vtables, the full component denominator and whole-ELF identity
remain open. Next check the neighbouring paired quote computation at 0x3c4a9b0.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:125:37` in 0x3c4a260; the harness had that code in `annotation.rs`.
It is now `spot_meta::token_mut` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
bodies.bin is byte-identical. census.json was regenerated with replay.sh --generate: it differs only in five symbol names of dependency code (node115_base cadence, chrono NaiveTime/NaiveDate helpers, one anonymous constant), whose hashes moved because src/node115-base changed on main after this packet landed (for example 59acb350b5, bef071ec92); the committed census would not have reproduced on current main either.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
