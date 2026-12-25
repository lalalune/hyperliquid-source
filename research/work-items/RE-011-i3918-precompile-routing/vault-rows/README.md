# RE-011 #3918 • Physical vault rows for 0x0802

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9291adee62ffeabe2c1fb800ce6270c937c1a525 supplied only the
logical deque index and a caller-provided lookup in the output adapter.

## Reproduce

From root, cached Cargo dependencies and tools listed in offline.log.

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-rows
bash "$q/replay.sh" >work/vault-rows.log && diff -u "$q/offline.log" work/vault-rows.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_rows.rs exported by address_reads.rs returns the borrowed 184-byte payload from either representation.
Test results: src/evm/tests/vault_rows.rs checks 49 keys against one tree and 23 deque heads through execute_vault_precompile, plus null root, leaf miss and five malformed snapshots.
Runtime logs: offline.log records static checks and the independent crate tests. No captured execution.

The callback FDE starts at VA 0x38e06a0 (file offset VA minus 4096).
layout.py decodes its full body and retains selected ranges. The first
word compared at 0x38e0a03 is tested against 2^63, formed by subtracting
one from RDX. Equality selects the root at +8 and height at +16.
At 0x38e0a43 the count is a little-endian u16. The loop compares the
query to successive keys at +2032 via memcmp, continuing for positive
results. The row cursor starts 176 bytes before the node and increments
by 184 before testing equality. Thus slot zero is +8 and eleven values
end exactly at +2032. On a smaller key or exhaustion the slot selects
a child at +2256+8*i unless the height subtraction borrowed.

The deque arm uses the vault-index helper. A clear AL bit and RDX below
length admit logical indexing. The conditional capacity subtraction at
0x38e0b8b is represented by VecDeque::get. The stride is 208 and +24
leaves 184 bytes. R15 supplies both calls at 0x38e0c10 and 0x38e0c29.
The callback table, comparator and helper relocations are in offline.log.

## Implementation and comparison

The synthetic tree fills all eleven internal slots and uses all twelve
child positions. The deque fixtures poison the four bytes after the key.
The tests check whole payloads, both helper arguments, ABI results,
gas and tag 7 misses. Static controls change 22 instruction fields one
at a time and reject each changed operand. No masks or compiled body
comparison for the enclosing callback. See vault-index for helper identity.

## Results and limitations

The caller supplies the observed variant. Opaque pointer resolution,
slice bounds, capacity checks on nodes and the traversal budget protect
offline fixtures and make no claim about malformed native memory.
Valid trees and sorted deques are assumed. No registry or full gate
requested. Next trace the timestamp helper at 0x44acdc0 from this payload.
