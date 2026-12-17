# RE-011 #3918 · evm transient address writer with buffered input

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source 99db1b6129385b6c18b26845a7a1f6d73856a612. The callback packet
left the 174 vs 171 byte writer unresolved. This checks the complete
state transition of the default physical crate's rehash_address.

## Reproduce

From repo root with work/ present and the locked dependencies cached,
run the following. offline.log records tool versions, bytes, FDE, direct
calls, local disassembly, expression samples, controls and Rust results.
Only independently built Rust tests run. The captured ELF is read as data.

```sh
a=research/work-items/RE-011-node115-transient-rollback-branches/address-prefix-i3918
python3 "$a/replay.py" >work/address-prefix.log
sha256sum -c "$a/MANIFEST.sha256"
```

## Evidence and comparison

The calls at 0x5be195a and 0x5be1b5f select the same FDE
[0x5be2e00,0x5be2eab), file offset VA minus 4096. RDI points to
two little-endian words a,b and a final u32. RSI holds the low and
high buffer words, seed pointer, accumulator and bit count at offsets
0,8,16,24,32. The multiply folds by XOR of product halves.
At 0x5be2e17 counts above 64 consume the old buffer before a,b.
At zero, the writer packs a,b over the empty buffer. Both paths
consume that pair and retain 32 bits. Counts 1 through 64 instead
append a using SHLD/SHL and the bit-six select, consume the result,
then leave b and the tail buffered at 96 bits. A count of 64 puts
all of a in the high half, with no shift by 64 in the machine.

Two clean locked offline Cargo release object builds (rustc 1.95.0,
--emit=obj) yield the same pinned 174-byte symbol without relocations.
The bounded Capstone analysis follows concrete count branches, reduces
shifts modulo 64, orders commutative operands and simplifies zero
identities. Other data remains symbolic, including both initial buffer
words. Expressions for all four stores agree at 129/129 counts, covering
58/58 target and 56/56 local instructions. No byte masks. Changing the
threshold loses count 64 alone. Swapping each length immediate separately
loses 64 and 65 counts. The test appends prefix.rs only to a temporary
copy and checks 17 byte lengths times 256 keys against independently
packed consumed blocks, before and after each of 17 suffix bytes.

## Limits

This is a specialized static check for these bodies with readable,
disjoint objects and normal returns. It ignores scratch registers, flags
at return, faults and timing. No claim of byte identity, unique source
attribution, or new registry credit (rust-core already covers this FDE).
No gate. Next check the distinct four-word writer used by slot removal.
