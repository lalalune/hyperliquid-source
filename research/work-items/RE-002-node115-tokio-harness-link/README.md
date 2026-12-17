# RE-002 · Tokio task harness, dispatch and cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static source comparison only. Neither the node nor the probe ran.

## Result

* All 25 distinct complete FDEs match byte for byte after independent
  placement. Their unlinked objects match 4,551 of 5,289 bytes and zero
  whole bodies. Nine earlier IDs covering 2,081 bytes retain their bounds
  and prior object hashes. Sixteen new FDEs add 3,208 bytes. The
  [report](linked-comparison.json) supplies IDs, offsets, source units,
  sections, extents, fields and SHA-256 values for [the bodies](linked-code.bin).
* The first of [seven aligned runs](linked-text.bin) covers 394 FDEs at
  `[0x5caca20,0x5cdbf20)`, including 3,060 bytes of linker padding within
  193,792 bytes. It extends the threadpool packet by three previously
  proven tiny-keccak bodies and nine Tokio bodies. No prior exact body,
  padding, jump table or alternate assignment adds a second credit.
* Tokio 1.53.1 (MIT, see the
  [runtime packet](../RE-002-node115-tokio-runtime-link/README.md))
  supplies reproducible source. Compatible earlier census labels and
  equal-body aliases do not fix the original node's dependency version,
  Cargo graph or a unique source instantiation. The next 3,700-byte FDE
  at 0x5cdbf20, the rest of the crate and whole-node equality remain open.

## Independent placement and controls

The executable probe and the new cdylib use Rust 1.95.0 and ThinLTO.
For the four task methods drop_join_handle_slow, poll, complete and
shutdown, the executable produced 406, 931, 581 and 247 bytes. The
cdylib emitted 410, 978, 589 and 278 bytes, in sequence with the five
preceding FDEs. GNU as and rust-lld relax six TLSLD/PLT32 pairs and
twelve DTPOFF32 fields using PT_TLS geometry (2,848 initialized, 4,480
total, alignment 16). The panic slot at 3,360 comes from comparing
all 203 trial bodies for the disjoint Rayon witness at 0x5c9f140.
Moving it eight bytes fails all four task comparisons.

The seven task pointer positions in the unique 80-byte table at
0x64c6908 follow the compiler's CGU 02 section 130. RELATIVE entries,
the RawWaker table and aligned neighboring source sections distinguish
the short wrappers. Eleven equal-shape sections yield 33 assignments
including 19 complete matches. All alternatives keep their IDs,
destination addresses, lengths, offsets and comparison results. A
separate 21-byte deallocator identity has identical instructions and
relocations. These are aliases of measured bodies.

The uncredited Builder drop in the earlier worker proof selects one of
27 complete trial assignments by matching its full bytes. This
disjoint comparison routes three Arc slots. Consecutive literals,
a second assertion preceding an independent literal in CGU 14,
source location records and the eight compiler-generated switch entries
resolve the data positions. [Switch bytes](switches.bin) are checked
separately. No target instruction operand supplies its own field.
Fixed-span matching omits compiler relocation fields only for candidate
screening. Final comparisons use all bytes. Controls include 202
individually shifted non-TLS fields, 34 alternative placements, the
four TLS shifts and eight altered switch destinations.

## Offline reproduction

Use the [threadpool prerequisites](../RE-002-node115-sysinfo-threadpool-link/README.md#offline-reproduction),
including the executable runtime objects, the three pinned registry
snapshots, cached archives and the verified node. The included lock is
the runtime lock with only the probe name changed. The
[offline log](offline.log) records two independent target directories
and exact replays, replacing local build paths with `(probe)`.

```sh
p=research/work-items/RE-002-node115-tokio-harness-link
sed 's/^name = "parkprobe"$/name = "taskguard"/' "$p/../RE-002-node115-tokio-runtime-link/probe/Cargo.lock" | cmp - "$p/probe/Cargo.lock"
CARGO_BUILD_JOBS=1 sh "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
