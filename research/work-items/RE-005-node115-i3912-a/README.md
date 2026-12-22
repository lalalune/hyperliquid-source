# RE-005 #3912 · Buffered order client IDs

Does OrderWireSerde.c retain its type when the serializer buffers a present
order ID? Yes. The alternate trading writer loses one layer. This is a valid
remaining behavior for [lalalune #3912](https://github.com/lalalune/hyperliquid-source/issues/3912),
also linked by ../RE-005-node115-twap-order-signing-writer. Issue attribution
and scope use the checkout and supplied checklist. Live status was not queried.

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay base e19bacc9b70d89f3363025e9c1c03c364461c88c. Static ELF only.

## Observations

../RE-010-alt-action-serializers/order-wire traced the asset and matched
parent instructions. ../RE-005-i3912-order-asset-wire left the optional
447-byte writer open. This packet follows its boxed child in three pools.
The catalogue seed list is empty. trace.py checks indexed .text boundaries
against the PC-relative start and range in each actual FDE.

| Parent (1197 bytes) | c call | Field (447) | Child (297) |
|---|---|---|---|
| 0x28926d0 | 0x28929c7 | 0x2512dd0 | 0x2508880 |
| 0x3be3a60 | 0x3be3d57 | 0x45a7530 | 0x459ea10 |
| 0x51789b0 | 0x5178ca7 | 0x4fee810 | 0x4fe3da0 |

Offsets below are decimal. Parent +181 loads the flag at stack +0xc6,
+190 adds six for the field count and +727 skips the call when zero.
The field helper alone can produce tag 14 on its other branch. With
flag one it advances one byte, passes the five bytes Cloid and calls
the child at +55. The child sends length 16, buffer length 34 and
zero skip flag through GOT 0x64e4d08. Its unique RELATIVE addend points
to 0x2eabb50 (398 bytes), which stores 0x7830 and indexes lowercase
digits at 0x455d40 by high then low nibble. Child +142 writes tag 12,
then boxes 64 bytes and writes 19 at +203 with name and pointer.
The caller checks 28 before wrapping the result with 15 at +151 and
incrementing the field count at +345.

## Interpretation and change

Vendored serde 1.0.229 private/ser.rs Content and the stores support
Some(NewtypeStruct("Cloid", String(...))). Absence omits c entirely.
The original bytes.rs fixed macro serializes directly to text. The new
order_c.rs adapter wraps just this field using the crate's own fixed
hex implementation. run.sh applies serialize_with to OrderWireSerde.c in
a disposable copy and makes the vendored Content module public there
for observation. No shared source or dependency versions change.

buffered.rs serializes complete Order values before and after. It checks
the ordered keys, nesting, JSON projection and every digit using the
ELF alphabet. Cases include absence, zero, all ones, ascending bytes and
each nonzero byte in every position. The unmodified crate gives zero named
values in 4,083 present cases. The adapter gives 4,083. JSON alone passes
both. Six independent in-memory bit flips per chain change the skip branch,
call displacement, name length, option tag, width or newtype tag. Each
must fail the decoded checks. offline.log retains selected output lines.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e), Cargo 1.95.0 (f2d3ce0bd), locked offline, two jobs.
Requires work/index/node-115-fde.tsv. Run with Bash.

```sh
p=research/work-items/RE-005-node115-i3912-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/i3912-a-final 2>&1 &&
grep -E '^(0x|rejected|original|orders|test result)' work/i3912-a-final | diff -u "$p/offline.log" -
```

make doctor reported analysis ready. make verify initially failed at
tools/elf_index.py on bf0aa9064 and passed on the replay base after sync.
The adapted crate passed 8 library and 2 integration tests with a vendored
chrono cfg warning. No node execution, target runtime comparison, malformed
Rust discriminant construction, allocation failure modeling or signing
claim. No compiled window comparison or masks, hence no candidate rows.
The original helper size difference, short forms, other Cloid users and
full component identity remain open. No gate or production change.
