# RE-012 #3927 | Five-directory startup sample

Linux x86-64 hl-node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Node-runtime allocation, Rust library dependencies. Base bdff2bb196.
The question is whether the startup iterator in the MIT
[height probe](../RE-012-node115-startup-end-height-rebuild/probe/node/src/startup.rs)
at 64667fec4e reproduces the allocation, iteration and cleanup in the
[sampling proof](../RE-012-node115-startup-end-height-window/PROOF.md).
Static analysis only.

## Evidence

Linked ELF virtual addresses, exclusive ends. The compiler produced both
complete STT_FUNC bodies together. Each has one intersecting FDE.

| Specialization | Caller | Extent | FDE | LSDA | Raw | Outside RELA | Placed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alloc Vec::from_iter | 0x595b2d2 | 0x5accff0..0x5acd160 | 0x13aee68 | 0x3ef0c4 | 334/368 | 328/328 | 368/368 |
| core Map::fold | 0x5acd0dc | 0x543dab0..0x543dc44 | 0x134f914 | 0x3a86f0 | 366/404 | 364/364 | 404/404 |

The caller writes five at 0x595b2b9. The collector takes the unsigned
minimum of the iterator words at +0x40 and +0x48, scales by 16 and uses
pointer 8 for zero capacity. The second bound check retains the reserve
call to 0x5963a10. At 0x543db40 the loop requests the next entry from
0x5152d00, checks the signed-min sentinel and decrements the budget
before the direct call at 0x543db64 to 0x595b520. Both result words are
stored unconditionally on normal return. The regular drain calls
0x51ded00. The landing pad writes back the initialized length and
calls 0x5251590 before resuming unwind. See the prior complete
[collector](../RE-012-node115-startup-end-height-window/native/5accff0.objdump.txt)
and [loop](../RE-012-node115-startup-end-height-window/native/543dab0.objdump.txt)
instruction exports.

The matching types support a reverse consuming BTreeSet<String> iterator
with take(5), map and Vec<Result<u64, Error>> collection. A failed height
read consumes one of the five attempts. Even if all five fail, the drain
cannot read a sixth height. Structural ordering and valid iterator
ownership are assumed. Calendar order, filesystem effects, dynamic
error types and concrete allocator behavior remain unknown.

## Implementation and comparison

[build.sh](build.sh) reuses the locked probe unchanged. A separate v0
node build with 16 codegen units and a ThinLTO driver inline threshold
of 300 keeps the fold out of the collector while inlining the reverse
iteration into the fold. At 225 the fold is only 255 bytes. At 500
the collector grows to 662 and the fold shrinks to 302. These are
reproduction settings for the probe. Original compiler options remain
unknown. The parent scan and directory reader remain unmatched at 866
and 2267 bytes versus 882 and 1818 in this build.

[census.json](census.json) includes unplaced code, field differences,
symbol names, full rejected exports, unwind records and destination VAs.
[census.py](census.py) binds the collector's fold reference to the exact
second symbol. Each object has ten four-byte PLT32 or GOTPCREL fields.
Only those fields are excluded in the middle comparison. Each is placed
using symbol or GOT slot plus addend minus field VA. The allocator
address at fold offset 257 is loaded into R15 for repeated indirect
calls. The verifier checks relative GOT destinations, the resume PLT
entry and the unique direct callers. [bodies.bin](bodies.bin) stores
the resulting code in table order. Zero raw-equal objects, two
relocation-qualified bodies, two equal after placement without masks.
No first-party credit or gate change.

The CIE, start and LSDA pointer fields are layout dependent. The CFI
matches apart from four additional trailing DW_CFA_nop bytes in the
fold object, reflected in its length word. The personality slot is
0x64efa28 → 0x5cad7b0. All 48 and 40 LSDA bytes match. Controls reject
772 single-byte mutations, four lengths and 20 incorrect destinations.
The latter pass if only the masked bytes are ignored. Whole-program
placement, transitive callees, error vtables and global unwind layout
remain open. Next isolate the parent scan's shared deallocation branch.

## Reproduce

From repository root on Linux x86-64 with fresh output directories.
No compiled probe or capture is executed. [offline.log](offline.log)
records versions and results. Add --write to the first census command
to regenerate the binary and JSON exports.

```sh
d=research/work-items/RE-012-node115-startup-sample-5accff0
p=research/work-items/RE-012-node115-startup-end-height-rebuild/probe
(cd "$p" && CARGO_TARGET_DIR="$(git rev-parse --show-toplevel)/work/start22" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release -j4 -vv)
for i in A B low high; do
    mode=$i
    case $i in A|B) mode=selected;; esac
    bash "$d/build.sh" work/start22 "work/sample22$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/sample22{A,B,low,high}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node115_startup_end_height_window tests.test_node115_startup_file_height_composition tests.test_node_runtime_startup_end_height_rebuild_115 tests.test_startup_end_height_static
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
