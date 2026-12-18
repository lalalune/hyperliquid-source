# RE-001 #3906 · Which cleanup paths does 0x37b8f50 use?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of one L1Map sequence visitor. Reference checkout
c19945d1e7d7909a644b887c47a61be35dc01d8c with the lane's
[constructor study](../RE-001-map-row-variants-3cbae00/README.md).
No gate change or component denominator.

## Evidence

The call at ELF VA 0x31e36b8 in the FDE beginning at 0x31e31c0 reaches
[0x37b8f50, 0x37b9296). The visitor bounds the initial allocation at
0x38e3 rows (floor of 1 MiB / 72), takes individual bytes at 0x37b9067,
calls 0x3807510 and checks the tag at result offset 16. The callee
constructs an error and writes 0x8000000000000001 at +16. This matches
the MessagePack byte iterator's invalid tuple element path. The code
includes a 72-byte push loop, but a nonempty byte string fails on its
first element. The empty case calls 0x3cb81c0.

A normal element error calls 0x3da7270 to walk stored pairs, then
releases the buffer. The grow failure landing pad at 0x37b926a calls
0x36d76f0 on the pending pair and 0x36d8f30 on the vector. Both pair
cleanup paths test a map at pair offset 16. The ring deallocation
at 0x36d7747 scales capacity by 48. The tree uses 0x3904b80, with
length at +494 and deallocation sizes 496 and 592.

## Implementation and comparison

[rows.rs](rows.rs) models a 16-byte tagged key and a 56-byte value
beginning with a nested L1Map. The inner key of 20 bytes and payload
of three words fit these ring and node sizes. Other field splits are
possible. The key ordering comes from the separate constructor study.
Variant names, payload types, field order on the wire and inner ordering
remain hypotheses. The synthetic tests exercise empty, nonempty and
truncated binary strings, reversed and duplicate keys, 64/65 rows
and 14563/14564 rows. Only the reconstructed Rust tests execute.

Two independent builds using the locked P06 reader harness reproduce
the same [object bytes](bodies.bin) and [operand records](census.json).
The experiment uses 16 reader codegen units, overflow checks, opt-level 3,
ThinLTO, a second consuming tree iterator, and the import and inline
thresholds in [build.sh](build.sh). Original build settings are unknown.

[Replay](offline.log) gives 769/838 raw and 766/766 outside 18
disjoint four-byte object relocations (PC32, PLT32 and GOTPCREL,
addend -4). Each captured displacement must resolve to its pinned
destination. The check also resolves GOT slots, verifies the duplicate
key literal and checks serde_core's overflow location suffix and
line/column. Absolute paths differ. Short, extended and every single
byte XOR-1 mutation fail, including in displacement fields. The complete
STT_FUNC and FDE extents agree. CFI agrees excluding CIE distance, PC
and LSDA pointer, and all 76 object LSDA bytes agree.

## Results and limitations

One relocation-qualified visitor, zero raw-identical visitors. No extra
credit for six matching callees or for the separate constructor result.
The constructor here is 477 vs 478 bytes. The inner dying_next is 671
vs 938. Both misses are retained. Nested operands, type identity, vtables
behind formatting, allocator and unwinder, CIE/personality and linked
ELF placement remain open. Next check whether another tree iteration
consumer reproduces the longer walker without changing the pair drop.

## Reproduce

At repository root on Linux x86-64 using rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and binutils 2.42. Use two fresh build directories.
Add --write to census.py to regenerate the comparison files.

```sh
d=research/work-items/RE-001-map-tagged-ring-37b8f50
bash "$d/build.sh" i15a
bash "$d/build.sh" i15b
python3 -B "$d/census.py" work/i15a work/i15b
cargo +1.95.0 test --offline --locked --manifest-path work/i15a/harness/Cargo.toml -p p06rows -j4 --target-dir work/i15test
(cd "$d" && sha256sum -c MANIFEST.sha256)
for va in 37b8f50:37b9296 3807510:3807594 36d76f0:36d779b 3da7270:3da73c4 3904b80:3904f2a; do
  objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
python3 -B "$d/register.py"
make catalogue
```
