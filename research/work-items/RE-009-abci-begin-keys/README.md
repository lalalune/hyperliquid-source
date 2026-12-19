# RE-009 #3923 · What does begin-block collect at 0x5b86500?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd2521cdbeeffff3d349a47e718039ef603. Static analysis.
Both ABCI apply-block paths use this one rust-alloc specialization.
Allocate it to exchange per the [direct caller inventory](../RE-010-i3919-exchange-owned-inventory/candidates.tsv)
and caller Locations. No first-party credit or gate change.

## Evidence

ELF virtual addresses, exclusive ends. The [verifier](verify.py) checks
decoded call instructions along both paths. The LEAs 60 bytes before
the projection calls point at 0x64aa470, a Location for
l1/src/exchange/begin_block.rs line 1396 column 54. That Location
belongs to the surrounding function.

| Apply block | Wrapper | Begin block | Projection call | Zero skips to |
|---|---|---|---|---|
| 0x5a04e40 | 0x5483850 | 0x54b66b0 | 0x54bf338 | 0x54bf38b |
| 0x5a06600 | 0x5483f50 | 0x54a9c70 | 0x54b2d08 | 0x54b2d55 |

Both callers pass endpoints in RSI and RDX with result storage at
rsp+0x60. They read length at rsp+0x70, iterate by eight and test
each word for zero before further processing. The collector at
[0x5b86500,0x5b8660b) takes the endpoint difference divided by 24.
Equal endpoints produce zero capacity and length and pointer 8.
For nonempty inputs it requests eight bytes per row. The four-row
loop at +0x80 loads offsets 0, 24, 48 and 72, then advances 96.
The remainder loop at +0xd0 advances 24. The result stores capacity,
pointer and length at offsets 0, 8 and 16.

## Implementation and comparison

[project.rs](project.rs) models the first word as a u64 key. The
other 16 bytes and the domain of the key are opaque. The repeated
ThinLTO builds emit identical complete alloc SpecFromIterNested
STT_FUNC bodies and reports. The exported projection has the same
bytes and relocations. [bodies.bin](bodies.bin) stores one unplaced
body. The full same-length FDE scan has one hit. The earlier rlib
build without cross-crate LTO kept an allocation shim call and
agreed in only 193/267 bytes.

[census.json](census.json) records the routes, raw differences,
relocations and frames. 261/267 bytes match raw and 259/259 outside
two four-byte GOTPCREL fields with addend −4. At +0x3d the allocation
uses slot 0x64df480 resolving to 0x6355830. At +0x107 raw_vec
handle_error uses 0x64df498 resolving to 0x141e264. Replaying those
observed slot addresses gives exact bytes. CIE agrees and the object
CFA has four additional trailing zero bytes. Neither side has LSDA
or personality. No vtable calls occur here.

Moving the projection to the second word fails at equal size.
Shortening the input to 16 bytes gives 389 bytes. Each one-bit
mutation outside the eight field bytes fails comparison. Changes
within those fields and both swapped slots fail destination checks.

## Reproduce

Use Linux x86-64, Python 3.12 and repository dependencies. The
[row-lists builder](../RE-009-abci-row-lists/verify.py) uses locked
offline release dependencies from node115-risk-spot-keyed-refresh,
including tikv-jemallocator. rustc 1.95.0, LLVM 22.1.2, edition 2024,
opt-level 3, checked overflow, PIE, four codegen units, ThinLTO,
staticlib and saved objects. Only compiler output is inspected.
From the repository root compare with [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-keys
rustfmt +1.95.0 --edition 2024 --check "$d/project.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/fresh73.log
cmp "$d/offline.log" work/fresh73.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b86500 --stop-address=0x5b8660b artifacts/node/115/hl-node
```

On a base without this window run `bash "$d/register.sh"`, stage
the packet and run `make catalogue`. The allocator, allocation error
implementation, callers and final linked placement remain open.
Next trace which keys reach 0x560b5f0 or 0x560b7f0 after the zero
test and the intervening lookups.
