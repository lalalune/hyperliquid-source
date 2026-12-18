# RE-010 #3924 · ReassessFees central map at 0x2d55bf0

Action-dispatch, Linux x86-64 node #115, ELF virtual addresses.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `3dc4885888942e34ec993a8b8a346b6c2c229f15`.
Static comparison of one caller body. No captured executable runs.

## Evidence

The 2,610-byte FDE at 0x2bed270 calls 0x2d55bf0 at 0x2bed5bb with
output at rsp+256 and input at rsp+128. The callee copies 24 input
bytes before calling 0x231f240. It skips sorting below length two, calls
insertion sort for 2..20 and the stable sort through the GOT for 21 or
more. It always calls 0x231a7a0, then compares the new length against 64.
The small branch forms a deque and shrinks it. The larger branch consumes
the vector at stride 48 and constructs a tree. The Rust model uses
20-byte keys and vectors with 152-byte elements. Stable sorting followed
by swapping equal adjacent rows before discarding the later slot keeps
the last value for each key.

The central FDE spans 0x2d55bf0..0x2d55d2a, end exclusive. The
[unplaced Rust object body](bodies.bin) matches 276/314 bytes raw and
274/274 outside ten four-byte RELA fields. All have addend -4. The
[census](census.json) records raw differences, complete bytes, field
symbols and target destinations, including the cleanup paths. All fields
are R_X86_64_PLT32 except the GOTPCREL field at +263.

| Field offset | Linked target | Inferred operation |
| --- | --- | --- |
| 36 | 0x231f240 | gather rows |
| 76 | 0x231a7a0 | deduplicate |
| 142 | 0x23b4050 | collect tree |
| 200 | 0x24d4570 | shrink deque |
| 247 | 0x26cbd50 | insertion sort |
| 263 | 0x64e8140 → 0x4f42680 | driftsort |
| 281 | 0x2ddd520 | drop vector |
| 302 | 0x2de20b0 | drop deque |
| 289, 310 | 0x63f0a50 | resume through PLT slot 0x64ee178 |

## Why the cleanup order changes

The ordinary Rust helper control produces the same extent but differs
at +279 and +300 outside RELA, reverses the two drop destinations and
adds a cleanup for [70,80). In the target, only the shrink at [192,204)
and the stable sort at [256,267) unwind to local handlers, +293 and +272
respectively. The sort handler drops the original vector at rsp+56.
The shrink handler drops the deque at rsp+16.

The probe models the deduplication call as non-unwinding using a Rust
function with the C ABI. This is an inference about the specialized code.
It does not identify the original source ABI. The independently checked
dedup body at 0x231a7a0..0x231a96c has no LSDA, matches 452/460 bytes
raw and 452/452 outside two GOTPCREL fields to 0x64df4a0 → 0x635de30
(sized free). The compiler emits a 14-byte adapter calling that specialization
with a panic guard. The target calls dedup directly. The verifier checks
the adapter's bytes and both relocations and records it separately. Only
the central body contributes a window. No second credit for dedup or the
adapter. CIE, CFA and call-site records compare equal for both FDEs under
the repository comparator.

## Reproduce

From the repository root on Linux x86-64 with Python 3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-reassess-central
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
bash "$p/cases.sh"
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The verifier copies the MIT [map probe](../RE-010-i3919-exchange-l1map-from-rows/probe)
under work, exposes its three operations and builds [central.rs](central.rs)
twice in fresh directories and once with the ABI control. It sets a private
CARGO_TARGET_DIR, RUSTFLAGS=`-C link-arg=-Wl,--unresolved-symbols=ignore-all`
and runs `cargo +1.95.0 rustc --quiet --release --offline --locked -j1 -p exch --lib -- -Csave-temps -Ccodegen-units=9`.
The executable tests use synthetic gather results with the standard allocator.
They cover empty, singleton, 20/21, 64/65 and repeated keys across the storage
cutoff. [Offline output](offline.log) includes the negative build and rejection
of each one-bit target mutation and each symbol substitution.

The gather function is an opaque call boundary. Rebuilding 0x231f240,
closing the sort, tree and shrink helpers, proving allocator identity and
reproducing actual link placement, data, vtables and the complete caller
remain open. This comparison leaves the identity gate unchanged.
