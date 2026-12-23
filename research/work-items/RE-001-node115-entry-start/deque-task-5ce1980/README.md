# RE-001 #3929 · Which task drop belongs to the displaced deque?

Node-runtime to foundation. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e4c58a3dadba0feeb1ecb98b33f6ed26aec179ce.

## Reproduce

At repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42, rustc 1.95.0 LLVM 22.1.2.

```sh
p=research/work-items/RE-001-node115-entry-start/deque-task-5ce1980
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >/tmp/tasks115.log && diff -u "$p/offline.txt" /tmp/tasks115.log
```

The prior [driver packet](../driver-release-5cf7eb0/README.md) authenticates
the displaced caller. Replay checks its entire output, uses its ELF VA
reader and verifies three existing catalogue body hashes and readelf -wf
ranges. Static only on #115. Only independent synthetic Rust tests run.

## Evidence

The catalogue labels 0x5ce1980 as one of twelve identical deque bodies.
The displaced call at 0x5cf881f passes core+64. Both spans of that deque
subtract 64 atomically per task and inspect the previous word shifted
right six. One selects the callback through header+16 then table+16.
Above one continues. Zero selects the assertion after the subtraction.
Both inline sites and both helpers use the same message at 0x94cff5,
location at 0x64c5f20 and panic slot at 0x64df730. The relative relocation
to 0x4495a1 identifies tokio/src/runtime/task/state.rs line 502 column 9.
The log retains only the path suffix and full path hash.

LSDA 0x402c44 separates callback and assertion landings. For the first
span the two routes converge at 0x5ce1acc and skip the current task,
calling 0x5ce0ab0 from 0x5ce1adc for subsequent elements. Then 0x5ce1aec
passes the wrapped span to 0x5ce0da0. A wrapped-span failure in the deque
instead reaches 0x5ce1aa2 and uses 0x5ce1abc. The slice's own unwind
loop calls the same single-task helper at 0x5ce0e2c. Nested cleanup
failures have separate action-1 rows. offline.txt records full ranges,
bytes, calls and both tables.

## Implementation and limits

Independent task.rs uses sysroot alloc, no Cargo dependencies. Two identical
rustc --edition=2021 --crate-name=task --crate-type=lib -Copt-level=2
-Cllvm-args=-inline-threshold=100 -Crelocation-model=pie --emit=obj builds
produce the actual linked pair of drop sections in one relocatable object.
The exploratory default -O queue build emitted an inlined 245-byte cleanup
instead of this 164-byte slice. No comparison credit for queue itself.

| VA | Raw equal | After explicit relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5ce0ab0 | 54/64 | 64/64 | 3 |
| 0x5ce0da0 | 144/164 | 164/164 | 6 |

Zero masks. Slice exception table 32/32 and assertion 39/39. The PC32
reference uses the target location address. The local location record
differs and remains excluded. Flips in each displacement and shift count
fail comparison. rustc --edition=2021 --test checks old counts at both
thresholds and wraparound using synthetic headers. AcqRel is a model
choice. Exact ordering, callback destinations, generic type, dependency
version and full ELF integration remain open. Existing windows need only
linkage annotation, no duplicate registration or gate. Next bind a concrete
task table's +16 entry from a scheduler enqueue producer.
