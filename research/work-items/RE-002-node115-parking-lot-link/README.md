# RE-002 · parking_lot, parking_lot_core and adjacent Rust helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [raw body image](linked-code.bin) covers 18 complete FDEs,
7,090 bytes. Fifteen rows upgrade earlier relocation-bearing sections.
Three new rows extend the measured denominator by 160 bytes. These
are the 24-byte std lazy TLS destructor at 0x5bb5200, the 98-byte
core Debug adapter at 0x5bb5220 and the 38-byte alloc RawVec grow
at 0x5bb6920. The [text image](linked-text.bin) concatenates five
distinct runs with all 158 alignment bytes and one already exact
144-byte RawVec helper at 0x5bb6950.

| First | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5bb3ca0 | 0x5bb4670 | 3 | 2,512 | 35 |
| 0x5bb4d00 | 0x5bb4f80 | 1 | 640 | 8 |
| 0x5bb5130 | 0x5bb5450 | 5 | 800 | 40 |
| 0x5bb5650 | 0x5bb59d0 | 1 | 896 | 11 |
| 0x5bb6070 | 0x5bb6a60 | 9 | 2,544 | 64 |

## Evidence

The [verifier](rebuild.py) uses the locked
[Tokio runtime probe](../RE-002-node115-tokio-runtime-link/probe/Cargo.lock).
The archive hashes and source locations are in the
[report](linked-comparison.json). The licensed inputs are parking_lot
0.12.5 and parking_lot_core 0.9.12 ([MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE)), smallvec 1.13.2
([MIT](SMALLVEC-LICENSE-MIT) or Apache-2.0) and the Rust 1.95.0
sysroot. The RawVec helpers also use the
[worker proof](../RE-002-node115-tokio-worker-link/README.md)
for jemalloc addresses. Every previously registered FDE is compared
at both endpoints and by digest before any upgrade.

* Candidate section shapes exclude the input relocations. The final
  checks use full unmasked FDEs and plain byte comparisons on each
  independently aligned text run. A unit shift of each of the 169
  fields in the new matches fails, and the two fields in the old
  RawVec helper have the same controls. Ten more checks exchange
  the BSS global slots, repeated source locations or Debug vtables.
* Three adjacent GOT entries bind WordLock unlock, create_hashtable
  and WordLock lock. The slot following the next gap addresses
  ThreadData::new. The two bordering data slots are RELATIVE pointers
  to adjacent eight-byte BSS cells. Source BSS order assigns
  NUM_THREADS and HASHTABLE. Both are used by ThreadData::new.
* The repeated source locations admit only one nonoverlapping
  arrangement in section order. Two Debug vtables precede lazy.rs
  98:36. The next two Debug pointers and five consecutive smallvec
  locations follow it. At 0x5bb5370 the prior smallvec 1.16.6
  candidate has the same unlinked bytes as 1.13.2. The local
  1.13.2 source agrees with all five line, column and token checks.
  Neither this observation nor a code match settles the historical
  Cargo graph or identifies every concrete type of shared glue.
* The Condvar message anchors the Layout, align and unreachable
  literals. The four-byte size field uses the sole aligned match
  in the observed packed constant run at 0x45a100..0x45a210. A
  separate NonZero formatter links against the usize Debug helper.
  A different sysroot method, debug_struct_field1_finish, resolves
  the two-character closing delimiter among 41 alternatives. No
  target instruction field supplies an operand for linking.
* Condvar::wait_until_internal at 0x5bb4670 still differs outside
  compiler relocation fields in 60 positions despite equal length.
  RawMutex::lock_slow at 0x5bb59d0 has 1,709 input bytes and 1,693
  target bytes. Both remain uncredited. The preceding RwLock
  helpers from the [signal proof](../RE-002-node115-tokio-signal-link/README.md)
  also remain open.

## Offline replay

Use Rust 1.95.0 with the cached locked dependencies, GNU as, rust-lld
and Python with pyelftools 0.33. The [offline log](offline.log)
records the two comparisons using separately built probe objects.
No node or probe executable was run.

```sh
p=research/work-items/RE-002-node115-parking-lot-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$base/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
