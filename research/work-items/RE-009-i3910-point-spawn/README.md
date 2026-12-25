# RE-009 #3910 · Blocking archive point requests

Storage on Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source base is 7f21f18d2f. Static analysis and offline compilation only.
The [Rust probe](probe.rs) is MIT. Dependencies retain their own terms.

## Evidence

- Change types: non-ui
- Proof of change: [Object records and binding evidence](records.json),
  [placed compiler code](code.bin), [compiler table](table.bin) and
  [target disassembly](disassembly.log).
- Test results: [Offline verification](offline.log) compares two Rust builds
  with the authenticated ELF. Neither the node nor the probes ran.

| Subject | ELF range, exclusive end | Raw compiler equality | Outside RELA | Placed |
| --- | --- | ---: | ---: | ---: |
| Point spawn | 0x2b3ddb0..0x2b3e09b | 663/747 | 663/663 | 747/747 |
| Cell drop | 0x2ab7290..0x2ab7361 | 171/209 | 169/169 | 209/209 |
| Task table | 0x6449510..0x6449560 | 80/80 | 24/24 | 7/7 dynamic entries |

Together the unlinked compiler objects agree at 834/956 byte positions
and 832/832 outside 31 four-byte fields. Both functions have existing
dependency records. The Tokio factory in agy-storage-point-spawn.json
and the inline rust-core Cell destructor use code.bin offsets 0 and 747
respectively, keeping their identifiers and earlier candidates. The new
data record holds only the task table. No first-party credit or gate change.

## Route and ownership

The [prior task comparison](../RE-009-node115-archive-task-ownership/)
left a 720-byte candidate for the 747-byte factory. In the target, at
0x2a19317 the caller moves three 16-byte pieces to the stack. At
0x2a19342 it supplies the Location 0x6443d58 for `base/src/lu.rs` line
116 column 5. It calls 0x2b3ddb0 at 0x2a1934e, saves rax at +0x98 and
calls 0x2e4b3d0 at 0x2a1936f. The factory increments the task ID until nonzero, moves a 48-byte
capture, installs state 0xcc and loads the
task table at 0x2b3de71. It requests 0x480 bytes with alignment 128 and
copies 0x480 bytes. At 0x2b3df61 the GOT slot 0x64e7718 supplies
0x5cf5100. Cleanup attempts 0xcc to 0x84 and can fall back to table
slot +32.

The [point poll](../RE-009-i3910-point-task/) calls the registered
point lookup 0x2698f40 at 0x2b2c078. A single RELATIVE entry selects that
poll in the authenticated image. Its address 0x6449510 also identifies
the table without reading the factory's PC32 displacement. The compiler
PC32 reference at +0xc4 selects an entire 80-byte input section.
Its seven R_X86_64_64 relocations name Tokio raw callbacks in the
[declared order](../../../src/net-utils/vendor/tokio-1.53.1/src/runtime/task/raw.rs).
Each target RELATIVE is checked by ordinal, callback FDE and target
hash against the [point version study](../RE-009-i3910-a-point-versions/).
The trailing words give offsets 1056, 32 and 48 for the trailer,
scheduler and ID.

The +16 deallocator at 0x2b2cf40 calls the same Cell destructor as
the point poll. The compiler deallocator and factory also name the same
Cell symbol. The destructor moves to the stage at +0x38 and calls
0x2ab3c40 on two paths. Unwind at 0x2ab7344 advances by +0x420 to
the trailer. Both destructor and factory reproduce their complete FDE
ranges, CFA programs, normalized CIE, exception sites and raw 52-byte
and 80-byte LSDA sections respectively.

## Placement and controls

The [checker](point_spawn.py) compares unlinked Rust before placement.
Only four-byte PC32, PLT32 and GOTPCREL fields with addend −4 are
masked there. It rechecks the [archive range and simulation references](../RE-011-i3922-simulation-spawn/records.json) against their own target
bodies. The range factory supplies 19 bindings. The dedicated point
table and point Cell replace its two task-specific references.
The simulation Cell supplies eight references. Both Stage calls
use the address recovered from the point poll. The two Arc symbols in
the factory must have the same order as in the separately checked
handle destructor. The panic template, memcpy import, relative GOT
entries and unwind PLT are checked separately.

The checker computes S + A − P from those bindings and the compiler
RELA records. No displacement from either subject chooses its own
destination. This is conditional on the observed sibling placements and
the supplied ELF load addresses. The registry uses the resulting code
with zero masks. The unplaced bytes, hashes, field records and raw
differences remain in records.json. Controls shift and drop each of
31 fields, cross table, Cell and Stage references, flip one bit at each
of 956 positions and change every table entry or offset individually.

The probe retains the actual BlockReader point operation and the
Result of CheckedArchiveRow or ReaderError. It keeps a pointer to
io::Error drop to model an address-taken destructor. With eight
codegen units, offset +657 loads a value instead of taking its address
and exception site 8 starts five bytes later. An exploratory three-unit
build reproduced the code but added four trailing DW_CFA_nop bytes
to the last FDE. Two units reproduce both code and frame.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Python 3.12, pyelftools 0.33, Capstone 5.0.7,
GNU binutils 2.42, libclang and a C++ compiler. The locked build
uses the [existing manifest](../RE-009-i3910-a-point-versions/Cargo.toml.in),
Tokio 1.53.1 with full features, tikv-jemallocator 0.6.0,
ThinLTO, checked overflow, v0 symbols and cold callsite threshold 45.
Cargo's offline cache needs the registry entries in [Cargo.lock.in](Cargo.lock.in). On Linux the two additional host crates are errno
and signal-hook-registry. RocksDB and Snappy are built from vendor
source at -O0. The two fresh probe directories share a dependency
cache. Neither executable is used as the source for comparison.
Both use saved post-ThinLTO relocatable objects.

```sh
set -eu
p=research/work-items/RE-009-i3910-point-spawn
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/point-spawn-target"
for suffix in clean-a clean-b; do bash "$p/build.sh" "$suffix"; done
python3 -B "$p/point_spawn.py" work/point-spawn-clean-a work/point-spawn-clean-b >work/point-spawn.log
cmp "$p/offline.log" work/point-spawn.log
```

Use `--write` on the verifier to regenerate the evidence, both binary
excerpts and the storage-point-spawn shard.

## Remaining limits

The table verifies callback roles and placements. This compile emits
five-byte forwarders for poll, output, join drop and shutdown. Only schedule and dealloc are
also compared as whole code witnesses here. The compiler's Stage and
io::Error helpers measure 205 and 173 bytes against 236 and 209. Exact original features,
source paths, global placement, callback implementations, native
dependency identity and whole-task behavior remain open.
