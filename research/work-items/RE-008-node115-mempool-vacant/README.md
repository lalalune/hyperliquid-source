# RE-008 #3926 · How does the mempool install a vacant entry?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 20fb72a422. Consensus call path, Foundation implementation. Static,
partial identity evidence. All ranges use ELF VAs with exclusive ends.

## Observations

The [multistep trace](../RE-008-node115-consensus-multistep-trace/README.md)
follows the deque case. The [inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
lists 0x2424d90 as caller-only. The caller at 0x2e1a120..0x2e1b59f
assembles a 64-byte input at rsp+0x330 and copies 88 bytes from rsp+0xd0
to rsp+0x1b0. At 0x2e1b37e it passes those two addresses after the result
pointer rsp+0x50. At 0x2e1b388 it passes the result to
[OccupiedEntry::get](../RE-001-node115-l1map-entries/README.md) at
0x2425560. The alternative replacement path calls 0x24252e0. After these
paths join, 0x2e1b3ce loads the Location at 0x6451c00, relocated to
node/src/consensus/mempool.rs, line 338 column 32.

The complete callee FDE at 0xd0c94c covers 0x2424d90..0x2424e74.
A zero first word selects the deque path. The pointer and index at +8
and +16 survive the call at 0x2424e4c. The key at +24 occupies 32 bytes
of the stacked pair, with the entire 88-byte value following it. The
returned handle starts with zero, pointer and index. The other path
moves 64 bytes into a temporary, leaves rdx pointing to the value and
calls 0x26d7800 at 0x2424ddf. Its four result words feed the common return.
See [offline.log](offline.log) for raw instructions and endpoint hashes.

## Implementation and comparison

[insert.rs](insert.rs) reconstructs the two paths with Rust's
VacantEntry::insert_entry and VecDeque::insert. The latter lowers to
insert_mut. Their exact destinations are independently registered by
[btree-owned-values](../RE-002-node115-btree-owned-values/README.md) and
[alloc-p03-unit-splits](../RE-002-node115-alloc-p03-unit-splits/README.md).
The handle interpretation is inferred from both calls, the shared
result and the previously matched consumer. The generic map operation
is allocated once to Foundation, consistent with that consumer, the
replacement operation and the RE-001 FDE residual ledger. The mempool
call establishes use by consensus. It cannot identify the original
module by itself.

Two builds give the same STT_FUNC, body, relocation entries and frame
records. [census.json](census.json) records 222/228 raw, 220/220 outside
R_X86_64_PLT32 fields at +0x50 and +0xbd (width four, addend -4), and
228/228 after resolving those calls. The source archive retains the
unmodified object section. CIE, extent and CFI agree after excluding
frame record placement and trailing DW_CFA_nop padding. No LSDA, dynamic
relocation inside the body, indirect call or vtable access was found.
A 96-byte value changes four fixed bytes, advancing the returned deque
index grows the body to 231 bytes, and every one-bit toggle at bit zero
of each target byte fails placed equality. Both one-byte extent changes
fail. No new credit for helpers or callers.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU binutils,
Python 3, pyelftools and Capstone. [build.sh](build.sh) records the flags
and uses only the Rust sysroot. No Cargo dependencies or target execution.
The checker reuses the RE-008 listener certificate comparison routines.

```sh
p=research/work-items/RE-008-node115-mempool-vacant
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/insert.rs"
bash "$p/build.sh" >work/vacant-replay.log
cmp "$p/offline.log" work/vacant-replay.log
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limitations

The row's Vec and words are layout stand-ins. Its fields and destructor,
the policy for switching representations, full caller, helper builds
in the same executable, and original build flags remain open. No gate
change. Next trace the 88-byte value back through 0x2e1a120 and
distinguish its extra 16 bytes from the 72-byte admission result.
