# RE-002 #3929 · Embedded Vec fields in 19 node #115 cleanup functions

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Nineteen 195-byte FDEs had the same compiler candidate in the original same-extent census, obtained from `ArcInner<…SendBuffer…>`. It matched 3,007 of 3,705 raw bytes. The observed code shape instead supports an enclosed vector at several different offsets. The comparison uses a Rust struct containing an opaque prefix and an ordinary `Vec` whose element has one potentially panicking destructor. The probe demonstrates a physical layout. It does not determine whether this container uses an Arc, H2, Hyper or a first-party type. The active comparison remains a rust-alloc candidate.

| Vec offset | Member offset | Stride | FDEs | Prior non-relocation errors per FDE |
|---:|---:|---:|---:|---:|
| 16 | 16 | 328 | 7 | 17 |
| 24 | 16 | 352 | 7 | 13 |
| 16 | 0 | 152 | 1 | 12 |
| 16 | 0 | 272 | 1 | 8 |
| 56 | 0 | 216 | 1 | 12 |
| 16 | 0 | 648 | 1 | 12 |
| 8 | 0 | 632 | 1 | 12 |

## Checks

Separate FDEs at 0x24b0930 and 0x24b3120 advance by 40 and 48 bytes through outer elements, add 16 to reach the drop member of the inner element, advance by 328 and 352 respectively, and clean up using 0x24aa000 and 0x24ad970. Siblings 0x300ab00 and 0x30037d0 show the same inner element shapes. Independent cleanup loops corroborate strides 152, 272, 648 and 632. For the 216-byte stride, 0x2f00c30 calls 0x2f02e80 on both cleanup paths. The stride itself rests on the measured loop and compiler comparison. `records.json` identifies the disjoint instructions checked in each case.

The unmodified compiler bodies match 3,273 of 3,705 bytes. All 3,249 bytes outside the 114 relocation fields agree. The local executable separately matches 3,279 of 3,705 bytes. None of the 19 complete FDEs is raw-equal. The object still differs in 432 bytes, the executable in 426. Each comparison retains calls to the opaque destructor, deallocation, unwinding and panic during cleanup as unresolved compiler operands. No destination is taken from #115 to complete any candidate.

The original 24/0/312 layout is reproduced byte for byte as a negative. Every alternate layout comparison fails, including perturbations at field offsets and strides. The scanner rejects 3,249 individual non-relocation flips and each of 114 omitted fields. The candidate corpus is the original HSE census only.

## Offline replay

Rust 1.95.0, cached locked Cargo dependencies, GNU readelf, Python 3, Capstone and pyelftools are required. From the repository root run

```sh
packet=research/work-items/RE-002-node115-tokio-vec-container-probes
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --target-dir "$scratch/$tag" --build
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Both builds used fresh directories and produced identical post-ThinLTO objects and executables. The compiler and linker complete before the capture is read. The executable's layout can vary by environment. Use `--output-dir` with a fresh directory to inspect any differences. No program was run.
