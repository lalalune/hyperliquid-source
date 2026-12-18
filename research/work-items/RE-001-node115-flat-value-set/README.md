# RE-001 #3929 · Collecting flattened 32-byte records at 0x22bc9a0

Consensus allocation, rust-alloc dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Does the caller of the known FlatMap iterator
match a sorted set collector including growth, sorting and unwinding?

## Observations

S3 row 17020 has empty attribution. Its complete FDE covers ELF VAs
[0x22bc9a0,0x22bce46). Both direct callers are decoded from their FDE
starts. The one at 0x2e157c0 calls at 0x2e18349, and 0x2e210f0 calls
at 0x2e2121e. The [earlier step comparison](../RE-001-node115-flat-values/)
records their empty slice cursors, the 408-byte outer stride and the
[mempool Location](../RE-001-node115-loc-edge-2e179b0/) in the former.

The collector copies 104 bytes of iterator state. It calls 0x22b3f00
at 0x22bca02 and 0x22bcbf5. That helper calls tree iteration at
0x238f9a0 twice in the code. The collector tests the output tag and
uses both optional slice spans, shifting by five for the 32-byte
elements. Ring spans are divided by 408 via a shift by three and
multiplication by 0xfafafafafafafafb. Empty input clears root and
length. The first allocation holds at least four records. Growth
calls 0x231e050 with size 32 and alignment one. A singleton bypasses
sorting. Lengths two through twenty dispatch to 0x26d28e0 and longer
inputs to slot 0x64e4e20 → 0x4f3ffb0. The leaf request is 368 bytes.
The final builder call at 0x22bcd81 goes to 0x1cfa2a0.

## Interpretation and comparison

The compiler emits alloc's BTreeSet::from_iter for a values projection
followed by flat_map over copied slice elements. The probe uses a
32-byte key, a leading vector and 352 opaque bytes for each map
value. The [round probe](../RE-001-round-22bc500/) provides compiler
context and a locked allocator. The surrounding types are stand-ins.
The role of each record and the original source names remain unknown.

Two links give 1,148/1,190 raw and all 1,138 equal outside thirteen
four-byte PLT32 and GOTPCREL operands. census.json retains .text hashes,
the FDEs, symbol names, offsets, addends and both destinations.
CFI agrees excluding placement fields and trailing DW_CFA_nop padding,
with both personality slots resolved. The LSDA header and 40-byte
call-site table agree. No vtable or literal reference occurs in the
root. The verifier rejects 1,207 mutations of source bytes, target
references and boundaries, plus each omitted field. Dropping the
vote sort from the probe produces a 1,963-byte negative.

In this link bulk push matches 2,115/2,215 raw and 2,115/2,115 outside
25 fields. Insertion sort matches 253/257 raw and 253/253 outside one
field. Their nested destinations remain unchecked. FlatMap::next is
415 versus 440. The verifier separately reproduces the earlier step
packet's 434/440 raw comparison outside two calls. Reserve is 117
versus 142 and large sort 285 versus 266. Only the caller is registered.
Allocator and unwind bindings are checked by role. Full helper, data,
indirect caller, unwind and whole-ELF identity remain open. No gate
change requested. Next isolate the 25-byte discrepancy in the linked
iterator while preserving this caller.

## Replay

From the repository root on Linux x86-64 using rustc 1.95.0
(59807616e), GNU binutils, cached locked crates, Capstone 5.0.7
and pyelftools 0.33, run

```sh
p=research/work-items/RE-001-node115-flat-value-set
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/flat-value-set.log
diff -u "$p/offline.log" work/flat-value-set.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static only. build.sh adds a 32-byte sort instantiation in the staged
base types library. The round script uses checked overflow, opt-level
3, ThinLTO, five final codegen units and --emit-relocs. To regenerate,
run the census command with --write, then --register and make catalogue.
