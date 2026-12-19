# RE-008 #3928 · Which withdrawals does the iterator release on failure?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, reference 6b159483d33a6cc9ac8d564d6cb098e16da0593a. Static only.

The [destination census](../RE-008-node115-staking-window-destinations/)
found four unregistered edges to 0x3d904b0. The [drain](../RE-008-staking-drain-collect-3d70460/)
and [pending step](../RE-008-staking-pending-step-3d6b810/) already compared
that body as a peer. Here we follow the same Rust symbols, decode both
exception tables, check release sizes on interrupted drains and register
the cleanup once as a rust-core dependency. No credit for the caller or tree.

## Observations

At 0x3d904b0..0x3d906ee the outer tag 3 skips to 0x3d905fd.
Tag 2 reads capacity, storage, head and length at +8/+16/+24/+32.
The loops at 0x3d9068d and 0x3d90559 step by 40 across the two
spans and release nonempty allocations with capacity shifted by five.
0x3d9057d..0x3d90594 releases the outer allocation at 40 times capacity.
The other path calls 0x390ae50 twice in the code, advancing until the
returned pointer is null. The value stride at 0x3d905c5 is 24 and
the allocation again uses 32 times capacity. At 0x3d905fd the remaining
two optional buffers have pointer/capacity pairs at +72/+88 and +104/+120.
The last release is a tail jump through 0x64df4a0, RELATIVE to 0x635de30.

The call-site tables in [census.json](census.json) give these exception paths.
Each row uses the PC of the call instruction. Action 0 has a cleanup pad
on these edges. The final pair have action 1.

| Call | Landing pad | Observed continuation |
| --- | --- | --- |
| 0x3d7047f | 0x3d706fe | jump to 0x3d70737, drop original iterator in r15 |
| 0x3d70606 | 0x3d70702 | drop moved iterator at rsp+88 then free output |
| 0x3d706af | 0x3d70700 | same cleanup after reserve |
| 0x3d706c3 | 0x3d706f9 | jump to output cleanup without repeating iterator drop |
| 0x3d9059e, 0x3d905ee | 0x3d906a5, 0x3d906a7 | converge, release both optional buffers and resume unwind |
| 0x3d7070a, 0x3d7073d | 0x3d70731, 0x3d7074a | panic in cleanup through 0x64df4c0 |

## Interpretation and controls

The inferred objects are a ring or tree of maturity buckets, two possible
inner row iterators and a separate output vector. The target has distinct
cleanup paths before and after moving the iterator. A failure in tree
iteration during cleanup can still release inner buffers. This establishes
static routes only. It does not establish that any report actually panics.

[bounds.rs](bounds.rs) monitors the first release of each allocated input
vector and the wrapped ring by pointer and requested size. It injects a
panic through the pending-underflow reporting boundary at every row in
turn, including the first and last, across 0/1/2/5/64/65/129 buckets of
both forms. Empty buckets have either zero or spare capacity. This runs
only against the independent Rust with the system allocator. The test
does not inject a fault into tree destruction or exhaust memory.

The two ThinLTO builds of the pending-step source agree. The 574-byte
section has 530 equal raw positions. All 526 bytes outside eleven four-byte
RELA fields agree. Eight GOTPCREL references load or use sized release,
two PLT32 calls bind the same tree step as Inspect::next, and one PLT32
call reaches the unwind PLT at 0x63f0a50. Each addend is -4. All 574 bytes
agree after placement without masking. The verifier checks the full FDE,
CIE personality slot, LSDA links and bytes (32 for cleanup, 76 for caller)
and CFI instructions allowing trailing zero padding per the pending verifier.
Only one same-length FDE matches outside RELA. Tests reject a shifted or
shortened body, a low-bit change at each placed byte, each shifted
destination and each shifted landing pad. An extra u64 widens the row
and changes the drop body to 602 bytes. An extra u32 fits in the padding
and leaves the unlinked code unchanged. Drop glue alone cannot identify
the exact fields.

## Reproduce

From repository root, Python 3.12.3, pyelftools 0.33, binutils 2.42 and
rustc 1.95.0 (59807616e), edition 2024, opt-level 3, overflow checks,
16 CGUs, ThinLTO import limit 100. The prior probe and allocator are
compiled directly with rustc. No Cargo graph or linked node is inferred.

```sh
p=research/work-items/RE-008-staking-withdrawal-drop-3d904b0
python3 -B "$p/census.py" >work/withdrawal-drop.log
cmp "$p/offline.log" work/withdrawal-drop.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3d904b0 --stop-address=0x3d906ee artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d70460 --stop-address=0x3d70750 artifacts/node/115/hl-node
```

Use `--write` for the raw census and `--register` for the existing
sharded visitor registration routine. The same-build tree step is still
938 bytes with 769 non-field differences, even though a separate
[wave 20 build](../RE-002-node115-wave20-sysroot-mono-census/) covers
its VA. Allocator and unwinder implementation, complete linked layout,
downstream debit and full staking identity remain open. No vtable
reference identified here. Next compare the debit cleanup at 0x3d5dfb0.
