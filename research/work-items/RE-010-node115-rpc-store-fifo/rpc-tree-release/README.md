# RE-011 #3922 RPC block trees under two codegen units

Component evm-rpc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2b4d0d613289fd0187c5c37833b3babaa7edef66. Can the unchanged MIT
RE-008 cleanup.rs ownership model reproduce both unresolved targets
of rpc-block-release? Static ELF VAs, exclusive ends.

## Reproduce

From repository root, fresh work/i3922/{tx,block,tree}, cached locked
dependencies. Linux x86-64, rustc 1.95.0 59807616e, LLVM 22.1.2,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. Retain the adjacent
transaction harness lock and tikv-jemallocator 0.6.0. No target execution.

    p=research/work-items/RE-010-node115-rpc-store-fifo
    a=$p/rpc-tree-release
    bash "$p/rpc-tx-release/build.sh"
    bash "$p/rpc-block-release/build.sh"
    bash "$a/build.sh"
    python3 -B "$a/replay.py" >work/tree.log
    cmp "$a/offline.log" work/tree.log
    sha256sum -c "$a/MANIFEST.sha256"

## Evidence

Change types: non-ui

Proof of change: The prior cdylib at opt-level 3 with checked overflow
and ThinLTO left 766 and 14 bytes unequal outside its RELAs. The new
build changes codegen units from 16 to 2, following the cg2 lead in
RE-002-node115-wave20-sysroot-mono-census record 955. It instantiates
the same two Rust tree types used by the RPC cleanup candidates.
The prior comparison is rerun and required to reproduce its complete log.

| Complete FDE | 16 units raw | 2 units raw | Placed |
|---|---:|---:|---:|
| [0x51dda90,0x51dde3a) dying_next | 145 | 906 | 938/938 |
| [0x524e570,0x524e8c1) BTreeMap drop | 811 | 825 | 849/849 |

Runtime logs: offline.log contains the ten inbound transfers from the
two Parent and Rows variants and Timeout, raw objects, FDE bytes and
placed comparisons. Six iterator calls and four map transfers now
resolve to matching whole Rust bodies. Each body uses four references
to sdallocx via 0x64df4a0. Both use navigate.rs line 600 column 48,
and the iterator also uses line 198 column 39. Verify both 24-byte
Location records and the 95-byte path through object R_X86_64_64 and
PIE RELATIVE entries. The three unwrap calls use 0x64df830.

## Implementation and comparison

Test results: Nine release tests passed. Two builds gave identical
comparisons. Both objects match after applying the 14 actual PC32 or
GOTPCREL fields as destination minus four minus field VA. No masks.
Raw equal 1731/1787 bytes, zero raw-equal functions, two placed,
zero unmatched. A changed first instruction, each flipped displacement
and wrong source lines fail equality. The LSDA control reported by
the shared comparator pertains to the upstream FIFO caller.

## Results and limitations

These are Rust dependency instances. Associate node115-w20-sysroot-mono-51dda90
and node115-rsc-524e570 with the RPC callers without new byte credit.
Different build partitions for callers and callees leave one-build
identity open. No claim about original build flags, full payload types,
whole ELF or a gate. Next compare the two panic paths from those trees
and their parent cleanup pads through their actual GOT destinations.
