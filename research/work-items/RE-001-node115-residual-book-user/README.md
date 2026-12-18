# RE-001 #3929 • Book user state conversion before MessagePack output

Orderbook, reference e0247d89ff. Static Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which conversion precedes four user fields in the book writers?

## Reproduce

From the repository root, with rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Only the compiler and static readers
run. No target or probe execution.

```sh
p=research/work-items/RE-001-node115-residual-book-user
bash "$p/build.sh" work/i11bu
python3 "$p/check.py" work/i11bu
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x38cef40 --stop-address=0x38cf7a5 artifacts/node/115/hl-node
```

Use `--register` on the Python command followed by `make catalogue` for
registration. The build uses the MIT hybrid map collector from
RE-001-node115-residual-star-collect and the existing jem_abi allocation
probe. Edition 2021, opt-level 3, overflow checks, ThinLTO, 16 codegen
units, v0 symbols and saved objects. comparison.json pins the sources
and gives raw comparison results. bodies.bin holds both compiled extents.

## Observations

Two empty S3 rows, complete .eh_frame extents in ELF VAs (.text file
offset = VA minus 0x1000). Independent callers first call 0x39161e0
or 0x3916060, then pass a temporary to the conversion and use the result
in a four-field writer. The first references 0x7a03fb through 0x7a03fe
(b r U u). The second emits b r U as immediates and references the same u.

| Conversion | Caller and call | Collect | Map cleanup |
| --- | --- | --- | --- |
| [0x38774d0,0x3877640) | 0x38cf3b0 at 0x38cf3da | 0x3bcbc80 | 0x38ef6f0 |
| [0x3877640,0x38777b0) | 0x38cef40 at 0x38cef66 | 0x3bcb1f0 | 0x38ef560 |

The conversion reads a hybrid map at +0x20, branches on the high-bit
sentinel, and scales each ring span by 224. It passes 72 bytes of
iterator state to a collector, inserts its 32-byte result at output +0x20,
moves the original map to +0x40, preserves the leading 32 bytes and moves
a 24-byte set to +0x60. The exceptional path drops the map, conditionally
frees capacity times eight bytes and drops the set. The target collectors
scale rows by 208 (for example 0x3bcb270) and compare length to 64.

## Inference and controls

These keys and widths agree with the two untriggered order maps of
UserStateSerde in RE-008-fam-a-order-decoders/state/l/src/book.rs.
The model retains all orders and also projects triggers into a second
map. The body establishes the conversion layout. The exact filter,
payload semantics and type of the first 32 bytes remain open. The
ring and 200-byte trigger are stand-ins. The two builds use distinct
crate names and word types to test layout sensitivity. Signedness and
the assignment of market names to VAs are arbitrary.

Taking the address of a converter that dropped the unsplit input gave
327 bytes. Destructuring the input but returning through a function
pointer with the set moved last gave 371. Constructing the set first
and calling directly from exercise produced both 368-byte STT_FUNCs.
Two builds of each agree. Each matches 347 bytes raw and all 344
outside six four-byte PLT32/GOTPCREL fields with addend −4. The verifier
checks all destinations, the free and cleanup slots, unwind PLT import,
FDE size and CFI, and the 28-byte LSDA. Swapping bindings, truncation
and flipping a bit at each position fail. Two separate FDEs, one shape,
no raw-equal bodies.

Both collectors are 339 vs 346 bytes, both map drops 108 vs 388, and
the set cleanup differs at equal length 730. These are negative controls,
not registered windows. Next test the external driftsort call and cleanup
boundary in the two collectors. Caller closure, data, CIE placement and
whole-ELF identity remain open. No gate change.
