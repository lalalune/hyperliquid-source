# RE-001 #3929 · ABCI user EVM state row writers

Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The bounded question is whether four unassigned S3 ledger entries are the
two writer variants of one first-party state row. Base 6cd3e447ba.

## Evidence

All coordinates are ELF VAs with exclusive ends. The code file offset is
VA − 0x1000. The key bytes use the first load segment, file offset equal to VA.
Each field wrapper loads 17 bytes of `user_to_evm_state` and calls a sequence
writer. The two paths in that writer call different instances of the same
row serializer. The table gives the immediate call site within the sequence.

| Field → sequence | Row call | Row FDE | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| 0x2ce9400 → 0x223c800 | 0x223cb82 | 0x2c6d280–0x2c6d57f | 695/767 | 695/695 |
| 0x3d2ebe0 → 0x417ad70 | 0x417b0f2 | 0x3c2fec0–0x3c301bf | 708/767 | 695/695 |
| 0x2ce9400 → 0x223c800 | 0x223cd0b | 0x2c6d580–0x2c6d958 | 920/984 | 920/920 |
| 0x3d2ebe0 → 0x417ad70 | 0x417b27b | 0x3c301c0–0x3c30598 | 935/984 | 920/920 |

The first wrapper loads the key at 0x60cf83, the second at 0x7ba580.
Both field wrappers already belong to ABCI. The row has application-specific
default filters and field order. This agrees with the separate
[slot 34 projection](../RE-009-node115-rmp-user-evm-state-root/README.md)
at 0x55fd910, outside this lane. No sequence, wrapper or third copy is claimed.

Two words at +0 and +8 contribute to the field count when nonzero. The
byte at +28 contributes when true. The three dwords at +16, +20 and +24
are compared with (0xf6401a, 0, 0). Only a difference includes the last
field. The map path emits keys g, t, b, T in that order. The array path
omits keys and uses the same count. At writer offset +11 the direct version
tests named mode, calls write_str for keys and handles allocation failure
when writing true. The buffered version tests +27, emits fixstr(1) and
the key inline and has nine reserve call sites. Both pass the four bytes
`Time` at 0x459f78 to a newtype writer. The marker conversion receives
0xc3 on the true path. The rebuilt conversion equals each target's 78 bytes.

## Implementation and comparison

[rows.rs](rows.rs) models the fields as two u64s, a bool and a chrono
NaiveDateTime newtype defaulting to the Unix epoch. These types and the
semantic interpretation of the defaults are inferences. The other roots
keep both writer modes and dynamic newtype names reachable during ThinLTO.
Two independent builds produced identical [object code](bodies.bin).
The stock rmp 0.8.14 control produced 735 and 969 bytes. In the isolated
build a temporary copy outlines the generic conversion, forces inlining
of its underlying to_u8 and allows string lengths to use to_u8 directly,
preserving the InvalidMarkerWrite error mapping. This isolates the observed
call boundaries while folding constant fixstr tags. The original dependency
source and optimization settings remain unknown.

Four disjoint targets, 3,502 bytes, 3,258 raw-equal bytes, 3,230/3,230
equal outside relocations. Four qualified bodies, zero raw-equal, zero
unmatched in the isolated selection. Two distinct compiler STT_FUNCs
occupy 1,751 bytes once in the archive. Each placement has its own
[record](comparison.json) with raw differences, hashes, xrefs, symbol
bindings and FDE bytes. Only four-byte compiler RELA fields with addend
−4 are masked. Each direct writer has 13 PLT32 calls and five PC32 data
references, each buffered writer 15 and one. The checker decodes all 68
destinations, verifies literal bytes on both sides, checks the marker body
and distinguishes the time paths by their downstream calls. Swapping twin
bindings, shifting a start, truncating a body or flipping bit zero separately
at each byte including every relocation must fail. CFI matches after the
12-byte record prefix. No LSDA occurs. Replay ignores only the compiler
CIE back-pointer and symbol disambiguators including anonymous constant
hashes. The original metadata is retained.

The map and array length writers and reserve helpers also match outside
their own relocation fields as controls. Their transitive bindings remain
open. The time probes measure 189 vs 172 bytes, the growth helper 382 vs
233. String and integer writer sizes differ as detailed in the records.
No helper credit, full unwind graph, vtable, original data layout, runtime
equivalence or gate change is claimed. Next compare the 172-byte Time
adapters and their distinct collect_str targets.

## Replay

From repository root on Linux x86-64 with Rust/Cargo 1.95.0 (rustc 59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
The build uses the locked RE-006 orderbook-twap-writers harness offline,
four jobs, opt-level 3, checked overflow, ThinLTO and 16 codegen units.
Use fresh directories one level below work. The final Rust probe saves
objects with a no-op linker. No captured program or probe is executed.

```sh
p=research/work-items/RE-001-node115-residual-user-evm-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i14first work/i14second; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# To register or regenerate after reviewing the bindings
python3 "$p/check.py" work/i14first --register
make catalogue
make verify catalogue-check
```
