# RE-002 #3929 · Crossbeam worker construction and cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. These three existing windows are upgrade candidates for
the coordinator. The denominator is unchanged.

| ELF interval (exclusive end) | Source interpretation | Before placement | Linked |
|---|---|---:|---:|
| 0x14e5d60..0x14e5e62 | Worker::new_fifo | 220/258 | 258/258 |
| 0x14e5e70..0x14e5f72 | Worker::new_lifo | 220/258 | 258/258 |
| 0x14f0010..0x14f0069 | ArcInner drop glue for padded deque Inner<JobRef> | 73/89 | 89/89 |

[Offline output](offline.log) records ELF FDE pointers, linked digests and
fields as decimal offset, ELF relocation kind and hex destination. All 605
bytes compare directly after placement, up from 513. No masks or target
instruction bytes enter the source image.

## Evidence and limits

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build record](../RE-002-build-provenance/provenance-115.json) both leave
the version open. The ELF path starts at 0x4355b7. Six RELATIVE records
pair it with deque.rs line 64 column 33, consistent with the subtraction
in Buffer::at in 0.8.5. The rebuilt source path has a different prefix and
length. Only the location semantics are compared across path layouts.

I rebuilt the [Rayon probe](../RE-002-node115-rayon-link/probe/) with
rustc 1.95.0 (59807616e), opt-level 3, ThinLTO and overflow checks.
Cargo.lock SHA-256 is
`8b45d34599bca087699529bae3f730271f3434501f3167bdf109713507f6e94d`.
It selects Rayon 1.10.0, rayon-core 1.12.1, crossbeam-deque 0.8.5
(archive SHA-256 `613f8cc01fe9cf1a3eb3d7f488fd2fa8388403e97039e2f73692932e291a770d`),
epoch 0.9.20 and utils 0.8.23. Upstream licenses remain in the Rayon packet.
The fresh CGU 2 sections agree byte for byte with the two archived
[zforks wave 3](../RE-002-node115-zforks-wave3-byte-matches/records.json)
inputs and the [wave join](../RE-002-node115-deps-wave-join/census.json)
cleanup. That cleanup came from a 0.8.8 build, so this body cannot
distinguish those versions. No private modification is required for these
bodies. The actual lock, flags, fork contents and other specializations
remain unknown.

The verifier checks compiler field offsets, kinds, symbols and addends
against [Rayon peer records](../RE-002-node115-rayon-link/linked-comparison.json)
and reproduces the disjoint 0x5bbfa10, 0x5bbfb20 and 0x5bc0490 bodies.
It retains their shared GOT slots and PLT binding, checks seven RELATIVE
destinations, memcpy GLOB_DAT and the _Unwind_Resume jump slot. It writes
signed destination minus four minus field VA for kinds 2, 4 and 9.
Only the local drop section and its Location change destinations.
The FDE index supplies candidates. The verifier reads the actual PC-relative
FDE starts and ranges and checks direct jump boundaries with Capstone.

Across 173 indexed 89-byte intervals and six locations, exactly two full
cleanup predictions agree. Excluding the known peer leaves 0x14f0010 with
0x63fbb88. This is a target-selected placement. Both constructors independently
require that remaining cleanup in their section-27 call at offset 240.
Substitution of the other valid cleanup fails in each. All 24 individual
eight-byte field shifts fail. The helper search alone earns no additional
coverage outside the three rows.

In the 0x156ba40 caller, the zero test at 0x156bae5 selects the LIFO loop
on equality and FIFO otherwise. Each loop passes rsp+64, increments the
returned reference count and reads the flavor byte at result offset 24
(0 FIFO, 1 LIFO). A second FIFO edge occurs in 0x153e850. This agrees with
rayon-core 1.12.1 registry.rs lines 239–256, including the separate FIFO
queue. The config field name and scheduler role are inferred. The verifier
rejects a one-bit change to the first call displacement after digest checking.
No caller, exception table, transitive helper, dynamic loader behavior or
runtime scheduling equivalence is credited.

## Replay from repository root

Python 3.12.3, pyelftools 0.32 and Capstone 5.0.7. The default replay
uses retained compiler sections and needs no Cargo cache.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-crossbeam-deque-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > work/deque-replay.log
cmp "$p/offline.log" work/deque-replay.log
```

Fresh object check used the locked public inputs. The fetch populated
the cache before the offline build.

```sh
set -e
m=research/work-items/RE-002-node115-rayon-link/probe/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path "$m"
CARGO_TARGET_DIR=$PWD/work/deque-build RUSTFLAGS=-Csave-temps cargo +1.95.0 build -j2 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$m"
python3 "$p/verify.py" work/deque-build/*/release/deps/rayonepoch*rayon_core*cgu.2*.o > work/deque-object.log
cmp "$p/offline.log" work/deque-object.log
```
