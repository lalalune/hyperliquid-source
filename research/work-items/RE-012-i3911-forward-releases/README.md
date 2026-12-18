# RE-012 #3911 · Can one build reproduce the input worker's release chain?

Transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference f0722c37d7, [forward-start](../RE-012-i3911-forward-start/start.rs).
Static ELF VAs. No new registry credit or gate change.

## Evidence

The [constructor comparison](../RE-012-i3911-forward-start/README.md)
reported six mismatched direct cleanup bodies. The
[earlier capture comparison](../RE-012-i3911-forward-capture/README.md)
needed two builds for the capture and receiver. In the new build the
same constructor body and all six cleanup bodies qualify together.
Three more releases reached from those six also qualify. Each row
in [records.json](records.json) includes the FDE and full compiler and
target bodies. [check.py](check.py) follows the compiler's actual section
references from the constructor, checks the target displacements and
GOT slots and requires a one-to-one symbol mapping.

| FDE start | Role inferred from the call chain | Bytes | Raw equal |
|---|---|---:|---:|
| 0x5a5ba50 | Worker capture | 123 | 91 |
| 0x5a56dc0 | Input | 84 | 73 |
| 0x5a3b0b0 | Task receiver | 482 | 442 |
| 0x5a3a4a0 | Task sender | 171 | 155 |
| 0x5a442b0 | Channel allocation cleanup | 209 | 194 |
| 0x5a3aaf0 | Replay links | 240 | 207 |
| 0x5a56e20 | Metered task output | 222 | 202 |
| 0x5a3a1e0 | Plain frame output | 222 | 201 |
| 0x5a47090 | Receiver drain guard | 130 | 117 |

At 0x5a7934a the constructor releases the initialized channel on
allocation failure. At 0x5a442e9 the cleanup calls 0x5818e00, compares
the first word against 0x8000000000000003 and drops messages through
0x5a4c620 while the word is at or below the threshold. It follows
block links at +0x808 and frees each 0x820-byte block via the pointer
from 0x64df4a0. The normal waker-release tail at 0x5a44349 jumps through
+24. The unwind path calls through +24 at 0x5a44370. The prior 196-byte
build had a call on the normal path and one shared return sequence.
The receiver guard 0x5a47090 calls the same pop twice and the same
message destructor. Its FDE has no LSDA.

The two 222-byte outputs have **identical unplaced code**. The capture
references 0x5a56e20 and the Links release references 0x5a3a1e0.
Their close destinations are 0x581c500 and 0x581c6c0. The channel
release slots are 0x64e6f00 and 0x64e71d8. Both use 0x64e6eb0
for the meter. Substitution of the task output relocations after
binding the plain sender fails the symbol consistency check.

## Comparison and limitations

Nine distinct helper FDEs have 1,682/1,883 raw bytes equal, 1,627/1,627
outside 64 PLT32 or GOTPCREL fields. Independent low-bit flips at all
1,883 target positions fail. All nine have equal CFI including padding
and equal LSDA bytes where present. The constructor at 0x5a79040 retains
the original 737/824 raw and 720/720 non-relocation result and 84-byte
LSDA. This build adds four DW_CFA_nop bytes to its CFI. The original
registered constructor retains the exact CFI. Address-dependent FDE
references are excluded. No twins or shared dependency bodies are added
to coverage.

The FnOnce worker is now 2,662 bytes against 2,760 at 0x5a35480.
Two list push calls are present but neither direct list pop call is.
Its bytes and PLT32 calls are retained as a negative result. No
aligned comparison of this worker. Exact waker vtables, supervision,
allocator internals, nested Task and queue operations and transitive
unwind paths remain open. Next isolate pop inlining while keeping
the release graph intact.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc/Cargo 1.95.0. [build.sh](build.sh) uses the same frame-send
lockfile, Tokio 1.53.1, tikv-jemallocator 0.6.0 and probe sources as
forward-start. Four codegen units, checked overflow, ThinLTO, opt-level
3, forced imports and inline threshold 225. Both compiler runs exit
zero with 414 LLVM failed-import diagnostics each, including syscall.
Counts by symbol are preserved. No probe or captured binary runs.

```sh
d=research/work-items/RE-012-i3911-forward-releases
w=work/i3911-forward-releases-replay
bash "$d/build.sh" "$w"
python3 -B "$d/check.py" "$w" >"$w/offline.log"
diff -u "$d/offline.log" "$w/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
