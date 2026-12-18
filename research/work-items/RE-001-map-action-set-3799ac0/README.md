# RE-001 #3906 · Can a set of 20-byte keys explain all three cleanup paths?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f03b751d6ab7f30685b2e55f98153a6ea231a39e. Static only.
Three relocation-qualified L1Map visitors, no gate change.

## Observed code

The first two calls below belong to the FDE at 0x31205b0. The last
belongs to 0x3c9abb0. Each enters a different complete .text FDE.
Addresses are ELF VAs, ends exclusive.

| Call | Sequence visitor | Input model | Raw equal | Equal outside fields | LSDA bytes |
|---|---|---|---:|---:|---:|
| 0x3120aa8 | 0x3781530..0x37818ef | copied bytes | 888/959 | 883/883 | 76 |
| 0x3120793 | 0x3799ac0..0x3799e67 | MessagePack slice | 869/935 | 863/863 | 64 |
| 0x3c9aca1 | 0x3786220..0x3786547 | JSON string | 749/807 | 743/743 | 60 |

The MessagePack visitors cap their initial allocations at 0x8000 rows
and compare a byte with 23 at 0x3781673 and 0x3799bc4. The JSON path
starts with capacity zero, loads the growth function from the GOT into
r14 at 0x378627a and calls it through r14 at 0x3786335. It tests 24
at 0x37862cd and 23 at 0x37862ef. All three call 0x3cb9cd0, construct
a duplicate key error and use the same tree cleanup targets. At
0x39094e0 the code walks nodes with length at +0xe6 and sizes 232/328.
At 0x3935fc6 a loop calls 0x39094e0. At 0x36d2a76 and 0x36d2aec vector
cleanup calls the walker and the tree destructor respectively.

## Reconstruction and limits

[rows.rs](rows.rs) models a 32-byte pair with a nested 23-value tag
and a BTreeSet at +8. The 15 unit variants and final payload with
eight alternatives follow the [constructor comparison](../RE-001-map-key-order-3cb2780/README.md).
[RE-010](../RE-010-node115-sub-deployer-table-decode/README.md)
provides the sub-deployer hypothesis. The visitor matches do not
establish a named schema, enum spellings or the address wire encoding.
The synthetic tests check order, all 23 keys, duplicates, short addresses,
empty input rows and truncated MessagePack against the Rust model.

The harness gives the tree iterator a second consumer. With that source
and an LLVM import limit of 60, the exploratory build with an inline
threshold of 210 produced 674, 636 and 548 bytes respectively. Raising
the threshold to 270 reproduced all three extents. These options are
experimental. [build.sh](build.sh) uses the locked P06 harness with 16
codegen units for p06rows, ThinLTO, opt-level 3, overflow checks and
no final link. Two clean builds produced identical [compiler bytes](bodies.bin)
and [records](census.json). The [offline log](offline.log) records tests
and comparison results. The replay shares the Location and FDE checks
from [the 56-byte visitors](../RE-001-map-evm-state-378eb40/census.py).

2,506 of 2,701 bytes agree raw. All 2,489 outside 53 disjoint
four-byte PC32, PLT32 and GOTPCREL fields agree. Every target operand
and GOT destination is checked. The duplicate key literal and overflow
Location suffix, line and column agree. The absolute paths differ.
A flip at each byte including every relocation operand, shortening and
extending each candidate all fail. CFI excludes the CIE delta, initial
PC and LSDA pointer. Exception tables agree byte for byte.

Following the object calls gives seven additional uncredited matches
outside relocation fields. The tuple reader at 0x322f800 agrees on
2,378 of 2,378 unmasked bytes and both relative jump tables (225 and
18 entries). The second table starts 900 bytes into the section, giving
a PC32 addend of 896. The other six are 0x380ad90, 0x43bbe20, 0x3935f50,
0x36d29c0, 0x30466c0 and 0x46f3240. This build misses the JSON element
reader at 0x3f76170 (799 vs 846), tree walker 0x39094e0 (671 vs 938)
and constructor 0x3cb9cd0 (486 vs 487). The separate constructor result
does not substitute for this callee. Nested data and vtables, remaining
helper destinations, allocator, unwinder, CIE/personality, linked
placement and whole-ELF behavior remain open. No visitor directly
references a vtable. Next isolate the walker under the same inlining
settings as its enclosing loop.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and binutils 2.42. Use fresh build directories. Only
synthetic Rust tests execute. Add --write to census.py to regenerate.

```sh
d=research/work-items/RE-001-map-action-set-3799ac0
bash "$d/build.sh" i14a1
bash "$d/build.sh" i14a2
python3 -B "$d/census.py" work/i14a1 work/i14a2
cargo +1.95.0 test --offline --locked --manifest-path work/i14a1/harness/Cargo.toml -p p06rows -j4 --target-dir work/i14atest
(cd "$d" && sha256sum -c MANIFEST.sha256)
for va in 3781530:37818ef 3799ac0:3799e67 3786220:3786547 39094e0:390988a 3935f50:3935fdb 36d29c0:36d2b20; do
  objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
python3 -B "$d/register.py"
make catalogue
```
