# RE-012 #3927 · Can the restart child's generated destructor match 0x2ac0140?

Node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 8df182abf2c69feb70d78ac2825f495f2385dedd.

## Reproduce

Run `bash research/work-items/RE-015-node115-restart-threshold-source/restart-join-drop/replay.sh`
from project root with assertions enabled. [offline.log](offline.log)
contains tool versions, inputs, disassembly, hashes, relocation records,
comparison metrics and focused results. The static instantiation in
src/node115-restart-delay/comparison/join_drop.rs imports the real
src/child.rs. It only emits objects. No worker, allocator or captured
code runs. The prior packet's offline tests run against the changed child.

For [baseline.log](baseline.log) use the same compiler arguments with the
previous child in an isolated tree containing the new comparison driver.

```sh
w=work/i3927/baseline
c=src/node115-restart-delay
mkdir -p "$w"/{src,comparison}
git show 8df182abf2c69feb70d78ac2825f495f2385dedd:$c/src/child.rs >"$w/src/child.rs"
cp "$c/comparison/join_drop.rs" "$w/comparison/"
rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes --emit=obj --out-dir "$w" "$w/comparison/join_drop.rs"
o=("$w"/join_drop.join_drop*-cgu.0.rcgu.o)
sec=$(objdump -h "$o" | awk '/\.text.*drop_in_place.*Request/{print $2}')
sha256sum "$w/src/child.rs"
objdump -wdr -Mintel -j "$sec" "$o"
```

## Evidence

The parent calls this destructor at 0x2aeff09 and 0x2af0570.
See [the earlier 188-byte manual model](../receive-child-drop/README.md)
and [poll and parent reconstruction](../restart-join/README.md).
FDE 0x4d2e84 in .eh_frame covers image VA 0x2ac0140..0x2ac01f5.
LSDA at 0x25bc0c matches all 14 meaningful bytes, including fallback
call +126 to landing +149. Padding is excluded.

The previous async child generates 221 bytes with middle state at
+0x9a, inner at +0x88 and task at +0x80. A separate borrowed preparation
future and Copy bounds on the two hooks avoid extra ownership flags.
With function items and a captureless diagnostic closure, rustc now uses
+0x98, +0x90 and +0x88 respectively. The handle's Drop uses the previously
observed 204 to 132 CAS and dispatch via task+16 then slot 4. The
allocator boundary supplies sized jemalloc release with zero flags for
alignment one. Rust orderings, task view and output type remain models.

## Implementation and results

Two independent ThinLTO builds agree on code, relocations and LSDA.
Propose one controller registration for the complete 181-byte body.
Source d73bfc2e14bb1793edd5e75cbf478c1fe1a40e3eca3ce2c97cf8fff4b75d2e8f,
target bcb2383ef8962f1d081c83b1b2151edc52b0c73601972128178b7a79fac19bfe.
166/181 raw, 165/165 outside four rel32 fields, 181/181 after calculating
each source displacement from the assigned VA and its destination.
No other masks. GOTPCREL fields +46, +92, +169 bind to 0x64df4a0,
relocated to the catalogue's _rjem_sdallocx at 0x635de30. PLT32 +177
binds to 0x63f0a50, slot 0x64ee178 for _Unwind_Resume. All addends
are -4. No source bytes come from the target.

187 controls rejected (one change per source byte, four incorrect
destinations, truncation and extension). All 11 tests pass per profile
including the 36 child scenarios. No full gate. The comparison assumes
target placement and leaves dynamic linkage, concrete task lifetime,
concurrency, worker behavior and enclosing ELF open. Next follow the
spawn task's output through try_read_output at 0x2b15630 to the join.
