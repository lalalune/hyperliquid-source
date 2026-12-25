# RE-005 #3917 bridge request allocation through finish_grow

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e. ELF VAs throughout.
Can the request row's own insertion instantiate the generic allocation
body and select the four independently placed jemalloc functions?

## Reproduce

From repository root with empty output directories and cached locked crates,
Python 3.12.3, pyelftools 0.33, GNU binutils 2.42 and Rust 1.95.0, run in Bash.
Cargo supplies the locked library dependencies. The two direct builds share
those dependencies. Only static object inspection follows.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-mutation
d=$p/flat-request-allocator
cargo rustc --manifest-path $d/Cargo.toml --offline --locked --target-dir work/al3917 --release --bin request -- -Csave-temps
set -e
d=$p/flat-request-allocator
deps=work/al3917/release/deps
for i in a b; do
 out=work/dir3917$i/release/deps
 mkdir -p "$out"
 rustc --edition=2024 -O -Ccodegen-units=16 -Clinker-plugin-lto --crate-type=rlib --crate-name growth "$d/lib.rs" --out-dir "$out"
 rustc --edition=2024 -O -Clto=thin -Ccodegen-units=16 -Csave-temps --crate-name request "$d/main.rs" --extern growth="$out/libgrowth.rlib" --extern tikv_jemallocator=$(ls $deps/libtikv_jemallocator-*.rlib) -L dependency=$deps --out-dir "$out"
 nm -S "$out"/*growth*.o|grep -E ' [tT] .*finish_grow| [tT] .*grow_one| [tT] .*amortized'
done
python3 "$d/replay.py" work/dir3917a work/dir3917b >work/allocator3917.log
diff -u "$d/offline.log" work/allocator3917.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: both direct builds produced identical growth objects. All 18 individual destination shifts by one byte failed equality. Both sibling replays and their manifests passed on this base.
- Proof of change: flat-request-growth's rlib left 175 bytes against 233. A preliminary ThinLTO build with only the row and address layouts gave 177 bytes and omitted rallocx. This probe adds a reserve user with alignment 32 and retains all four branches. The extra type is a compilation control. No inference of a 32-aligned bridge record.
- Runtime logs: offline.log records the complete target and source hex, actual object references, FDEs, RELATIVE slots, native body hashes and controls. No captured or probe binary was executed by this comparison.

## Implementation and comparison

lib.rs includes the sibling growth probe. main.rs retains insertion and
the two vector operations through black_box. The global allocator is
tikv-jemallocator 0.6.0 with tikv-jemalloc-sys 0.6.1 as locked. The
selected flags and dependencies are a source hypothesis. For each complete
FDE we apply only the object's PC32, PLT32 or GOTPCREL fields with addend
-4 at the stated placements. No masking. Unlinked equality is 286/320 at
0x454e530, 132/144 at 0x455f840, 94/100 at 0x43bc210 and 217/233 at
0x43bd550. Four relocation-only matches, zero raw-identical or unmatched
bodies. The first three calls are followed by their actual object names.
The last four GOT slots resolve independently to the symbols in
RE-002-node115-jemalloc-source-link. Replay checks those complete linked
bodies against the target and their recorded hashes without rebuilding C.

## Results and limitations

For 104-byte stride and alignment 8 a valid positive allocation goes to
malloc at 0x6355830 or realloc at 0x635a7a0 depending on old capacity.
The shared helper also retains mallocx and rallocx. This connects an
existing foundation comparison (node115-w20-unattributed-b-43bd550)
to the request probe. No new window or gate. Other insertion operands
use prior placements. No proof of original types, whole link, unwind
behavior or execution. Next follow the two branches of 0x141e264.
