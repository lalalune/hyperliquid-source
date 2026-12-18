# RE-001 #3929 · Nested map cleanup with 88-byte dispatch rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ac908aa9d3, S3 empty-attribution row 21107. Can a Rust
BTreeMap owning iterator over the hybrid map from the
[store block analysis](../RE-011-i3922-store-block-tx-count/README.md)
account for all of 0x24812e0? The storage packet RE-009-i3910-archive-cleanup
already registers this FDE on main at 2734fd32ac. This independent
alloc comparison and its helpers receive no new registration or
credit. The original concrete types remain unresolved. No gate change.

## Reproduce

At the repository root on Linux x86-64 with Python 3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 and cached locked dependencies, run

```sh
p=research/work-items/RE-001-node115-dispatch-rows
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate with `python3 -B "$p/census.py" --generate` and refresh the manifest.
The allocator uses the upper-struct-drop-glue harness lock, offline,
four jobs. Two independent rustc invocations share that cache. Both
use edition 2024, -O, 16 codegen units, overflow checks, ThinLTO,
save-temps and linker=true. Selected object files agree. See census.py
for commands, offline.log for compact results and census.json for hashes,
symbols, FDEs, field bytes and callers. Static analysis only.

## Evidence

ELF VAs, end exclusive. The only qualifying parent with the observed
destinations is 0x24812e0..0x248148e, 387/430 raw equal and 382/382
outside 12 four-byte relocations. The other masked matches 0x39403e0
and 0x5254400 use different helpers. There are 30 direct calls and
one jump, including the call at 0x2a0bd2f from the
[block_system_txs future](../RE-011-node115-evm-rpc-identity-batch-9/README.md).
The sole direct edge to 0x2435970 is the cleanup call at 0x248147b.
Its relocation names the outer iterator DropGuard. The guard at
0x2435970..0x2435b0b agrees at 380/411 raw and 371/371 outside ten
fields. It already has S3 attribution and receives no registration.
Both complete STT_FUNC lengths match the FDEs. CFI programs agree
excluding zero padding. The 60- and 40-byte exception tables agree.

The 32-byte stride at 0x2481395 and negation overflow at 0x24813a7
select the tree arm, which calls 0x2483990. The deque arm scales by
88 at 0x24813f6 and 0x2481421, and calls 0x24abca0 for each contiguous
run and on cleanup. That helper calls through slot +32 at 0x24abcd9,
tests a word at row +40 and conditionally calls the second slot +32
at 0x24abcf3. The inner tree uses a 40-byte key and a 48-byte value,
as seen in the two scaled index computations starting at 0x24839da.

## Inference and controls

probe.rs uses layout stand-ins for the table, data, key and tagged
value, with a Rust Drop invoking the function pointer. A two-variant
value reproduced the parent but left four non-relocation differences
in each of the inner tree and slice destructors. Giving the tag a
third possible value reproduced both helpers (231 and 186 bytes)
outside relocations. The actual number and meaning of variants, the
table identity and concrete dispatch targets remain unknown.

Only PLT32 and GOTPCREL operands with addend -4 are masked. The
verifier checks each destination including sdallocx, panic_in_cleanup
and the resume import. One-bit opcode changes and short bodies fail.
Each of 22 redirected operands passes the masked test and fails the
destination check. The outer dying_next at 0x2442b80 remains a
958-versus-938-byte mismatch. Neither the helpers nor indirect edges
receive credit. No personality, full unwind or whole-ELF claim. Next
check the split of the outer tree iterator across codegen units.
