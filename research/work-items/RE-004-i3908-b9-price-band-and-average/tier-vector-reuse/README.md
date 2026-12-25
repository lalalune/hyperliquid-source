# RE-004 #3908 assets · tier row allocation reuse

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at ba7c199a9e9ed6f7e350fc1a3aa2456e87d234c3. Addresses are ELF VAs.

## Reproduce

From the repository root on Linux with the locked tier-duplicate-order
dependencies and rustc 1.95.0 installed, run

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/tier-vector-reuse
mkdir -p work/i3908
bash "$q/build.sh" >work/i3908/vector.log
cmp "$q/result.log" work/i3908/vector.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The parent replay rebuilds both offline ThinLTO trees and checks the
constructor and conversion against their recorded output. Only local
Rust tests execute. The log gives compiler, LLVM, readelf and Capstone
versions, complete target and source bytes, instructions and bindings.

## Evidence

The prior constructor comparison ended at the SpecFromIter call.
The two stores at 0x3cc5c1c and 0x3cc5c26 pass identical base and
current pointers. The end pointer uses a stride of 40. The >64 branch
calls 0x387b360 which leaves RSI intact until 0x387b376. Thus the
equality at 0x3d7bea8 sends this caller directly to 0x3d7bf46. The
output keeps the allocation even with fewer than half its slots used.

For other valid iterator states the unsigned branch at 0x3d7bedd
reuses storage via memmove at or above floor(capacity/2). Below it,
an empty tail skips reserve. A positive tail passes alignment 8 and
size 40 to reserve at 0x3d7bfa6. With zero old capacity this selects
max(4, remaining) slots. The grow helper checks multiplication overflow
and the 2^63 minus alignment limit before the ordinary malloc path.
These alternate paths are controls, with no evidence of an advanced
iterator from this constructor.

## Implementation and comparison

The actual parent PLT32 symbol selects the first function. Follow the
next two object calls by exact symbol in both builds. Both agree.

| Rust alloc FDE, exclusive end | Raw bytes equal | Placed | Fields |
|---|---:|---:|---:|
| SpecFromIter 0x3d7be90..0x3d7c031 | 386 | 417 | 8 |
| reserve 0x43bd910..0x43bd99e | 130 | 142 | 3 |
| finish_grow 0x43bd550..0x43bd639 | 217 | 233 | 4 |

Zero raw bodies, three complete placed bodies, 733/792 raw bytes.
No masks. large-tier-map/check.py applies S+A-P with A=-4 to zero
PLT32 and GOTPCREL fields using decoded destinations or slots.
Check RELATIVE addends, versioned memory imports and unwind PLT.
All 15 one-byte shifts and 792 single-byte mutations differ.
The additional Rust test checks 60 iterator cases for pointer reuse,
capacity, length and ordered payload retention in a separate harness copy.

## Results and limitations

This binds the existing shared alloc comparisons to the tier build.
Deduplicate against foundation including node115-coll-w12-3d7be90
and node115-coll-w12-43bd910. No additional first-party credit.
Placement depends on target layout. Allocator internals, unwinding,
the initializer discrepancy and whole-node identity remain open.
Next follow the <=64 deque path through 0x4565590.
