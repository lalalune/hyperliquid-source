# RE-001 #3929 · Exchange order items and borrowed MessagePack TWAP creation

Exchange component, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Four exchange writers and two rmp-serde .text FDEs have blank attribution in the S3 ledger.
Follows the [exchange reply writers](../RE-001-node115-exchange-reply-writers/README.md).

| ELF VA range, exclusive end | Interpretation | Raw equal | Equal outside relocations | CFI rows |
| --- | --- | ---: | ---: | ---: |
| 0x5183a40..0x5183c1e | Borrowed MessagePack TWAP creation | 426/478 | 414/414 | 11 |
| 0x5188f20..0x5189312 | Borrowed MessagePack order item | 899/1010 | 878/878 | 15 |
| 0x5189320..0x51899b7 | Owned MessagePack order item | 1578/1687 | 1551/1551 | 14 |
| 0x51899c0..0x518a130 | Compact JSON order item | 1727/1904 | 1704/1704 | 14 |
| 0x5271d10..0x5271e24 | Owned quantity field | 247/276 | 244/244 | 10 |
| 0x5270a00..0x5270ae6 | Owned cloid field | 217/230 | 214/214 | 12 |

## Observations and interpretation

In 0x4d8fcd0, 0x4d9010a references `twapOrder` and 0x4d90135 calls
0x4e0c240. That wrapper references `data` at 0x4e0c251 and jumps to
0x5183a40 at 0x4e0c27c. Both parents call 0x57cf860. The child refers to
`status`, `running`, `error` and `twapId` in that order.

The order reply at 0x518a280 writes `statuses` and calls
0x52e32a0. Three sites there call 0x5188f20. The table at 0x91d214 has
five signed offsets relative to its base. They resolve to function
offsets 42, 382, 282, 330 and 171 for filled, resting, waitingForFill,
waitingForTrigger and error. Each equals the local table's PC32 addend
minus the entry offset and lands at a decoded instruction start.
Both quantities use 0x526ff60 and both optional IDs use 0x526ebb0.
See the [nested field analysis](../RE-001-node115-order-status-nested-fields/README.md).

For the owned sink, 0x518a130 calls 0x52b4250 which calls 0x5189320.
For JSON, 0x518a360 passes the statuses key to 0x5094fe0 which calls
0x51899c0 twice in its loop body and remainder paths. The same variant
order appears at 0x91d228 and 0x91d23c. All ten targets are checked
against compiler table entries. JSON references two serde_json panic
Locations, 747:42 and 768:42. The source suffixes agree across different
build paths. The GOT panic target is 0x1680e60.

For the first two bodies, map and array selection uses a flag at
serializer offset 11. The call paths and [probe](replies.rs) support
a borrowed Vec sink. Rust names,
field wrappers and the original codegen profile remain inferred.
Using serialize_with on the quantity and client ID fields emitted 1054
bytes. Separate Quantity and Cloid types give the observed 1010.

## Owned MessagePack field helpers

The compiler calls in the matched parent identify two rmp-serde
SerializeStructVariant::serialize_field instantiations by symbol. At
0x51895e3 and 0x518960a the totalSz and avgPx sites both target 0x5271d10.
A local quantity_text function yielded 274 bytes with two direct calls.
The separate [amount crate](../RE-012-info-amount-chain-115/amount.rs)
gives 276 bytes with two calls through 0x64e5bd8 to 0x44a61d0.
The deallocation slot resolves to 0x635de30 and the PLT target imports
_Unwind_Resume. Its 28 LSDA bytes match at 0x39d224. Both cloid sites
0x518967e and 0x5189738 call 0x5270a00. The 34-byte stack buffer and
impl-serde serialize_raw reproduce the call through 0x64e4d08 to
0x2eabb50. These two windows belong to vendored-crates following the
[SetBole fields](../RE-005-i3912-bole-limit-fields/README.md).
The borrowed quantity copy uses a different serializer offset. No
additional credit for the borrowed helpers or other dependencies.

## Comparison and controls

[Unlinked symbols](objects.bin) and target agree on 5094/5585 raw bytes and
5005/5005 outside 145 compiler RELA fields. [Records](records.json)
retain raw differences, edges, symbols and frame rows. The verifier
checks each four-byte PLT32, PC32 or GOTPCREL operand with addend -4,
decodes each target destination and compares the literal data. All 76
interpreted readelf CFI rows agree after whitespace and function-relative
PC normalization. Only the quantity field has an LSDA.

All 5585 low-bit body mutations, 28 LSDA mutations and six truncated targets fail. For each
borrowed writer an equal-length owned sink has identical relocation offsets but
uses serializer offset 27 in four places. Both fail. No twin credit.

## Build and limits

The earlier TWAP probe emitted 401 bytes. The observed out-of-line calls
motivate retaining four rmp helper boundaries. [build.sh](build.sh) adds
only `#[inline(never)]` on write_map_len, write_array_len, write_str and
write_uint in a scratch copy of vendored rmp 0.8.15. It compiles
unmodified rmp-serde 1.3.0 and uses the locked RE-007 harness dependencies.
The second build for the owned and JSON cases uses the harness rlibs
unchanged and ThinLTO import limit 100. Keeping Displayed and reserve
users follows the [JSON status probe](../RE-001-node115-exchange-json-status/README.md).
An earlier JSON trial with primitive fields gave 1917 bytes.
These comparisons test codegen choices. They do not establish the original annotations
or crate versions. Existing window labels at 0x57ce100, 0x57ceba0 and
0x57cf860 use rmp 0.8.14 and at 0x57d00b0 use 0.8.15. Their local vs
linked lengths are 294/735, 294/735, 539/1201 and 837/405 respectively.
The borrowed client ID helper measures 233/344.
[offline.log](offline.log) records every helper length, including the
501 vs 492 entry writer at 0x5077210. Equal lengths alone give no
identity evidence. Linked unwind encoding, transitive call targets and full
exchange identity remain open. No gate changes.

## Reproduce

From the repository root with rustc 1.95.0, Linux AMD64, Python 3,
pyelftools, Capstone and GNU binutils. Static analysis only. Initial
capture used --record, then --register and make catalogue. Keep the source path fixed for LLVM symbol suffixes. Two separate
build directories reproduce [offline.log](offline.log).

```sh
set -eu
p=research/work-items/RE-001-node115-exchange-item-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/borrow-a work/borrow-b; do
    python3 -B "$p/replay.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
objdump -d -Mintel --start-address=0x5183a40 --stop-address=0x5183c1e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5188f20 --stop-address=0x518a130 artifacts/node/115/hl-node
```
