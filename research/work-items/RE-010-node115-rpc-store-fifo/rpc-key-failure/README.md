# RE-011 #3922 — RPC key growth failure branches and unwind records

Component evm-rpc, node #115 Linux x86-64 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e. Static comparison.
Can the same RPC ThinLTO build explain both failure branches, their
panic data and the unwind instructions for the entire measured chain?

## Reproduce

From root with the adjacent rpc-key-finish offline build, rustc 1.95.0
(59807616e), LLVM 22.1.2, Python 3, pyelftools 0.33, Capstone 5.0.7.
The parent build.sh uses its locked allocator, release thin LTO, overflow
checks, opt-level 3, save-temps and LLVM inline threshold 100.
Rust library code retains the upstream MIT or Apache-2.0 terms.

    d=research/work-items/RE-010-node115-rpc-store-fifo
    bash "$d/rpc-key-finish/build.sh"
    python3 -Bu "$d/rpc-key-failure/replay.py" > work/errors.log
    diff -u "$d/rpc-key-failure/offline.log" work/errors.log
    sha256sum -c "$d/rpc-key-failure/MANIFEST.sha256"

Only independent tests execute. Allow test timing to vary. No allocation
failure was triggered and no captured code ran.

## Evidence

Change types: non-ui

Proof of change: rpc-key-finish stopped at the error slot. Here the
grow_one relocation names the handler in the post-LTO alloc object.
At ELF VA 0x5962b9a the failure tag branches to 0x5962bb4, bypassing
the descriptor stores. Result words +8 and +16 enter RDI and RSI.
The call at 0x5962bbe uses slot 0x64df498. The previously identified
RE-001-node115-reserve-growth destinations also hold for this RPC path.

| Full FDE, end exclusive | Raw | Placed | Transfer |
| --- | ---: | ---: | --- |
| 0x141e264..0x141e279 | 13 | 21 | zero RDI via 0x64df6b0, otherwise 0x64df490 |
| 0x141e280..0x141e29d | 17 | 29 | panic_fmt via 0x64df6b8 to 0x1680e80 |
| 0x141e251..0x141e264 | 15 | 19 | allocation handler via 0x64df6a8 to 0x5c827a0 |

Layout overflow leaves the second payload word unspecified. The zero
branch does not consume that word. On a null allocator result the
nonzero alignment selects the other branch, which swaps size and
alignment before dispatch. This is inferred from the compared code.

Runtime logs: offline.log retains raw and placed bytes, original ELF
records, symbols and controls. The two PC32 references identify the
17-byte capacity overflow message at 0x456d73 and 24-byte location at
0x63f3cf0. The object's R_X86_64_64 filename reference corresponds to
the target RELATIVE addend 0x44a7ae. All 80 path bytes match, including
the compiler revision, with raw_vec/mod.rs line 28 column 5.

## Implementation and comparison

Test results: Before and after rebuilding the two harness crates the
logs agreed. Three additional functions match 45/69 raw and 69/69
placed with no code masks. GOTPCREL and PC32 use S - 4 - P with observed
bindings. The seven-function total is 647/706 raw and 706/706 placed.
Shifted filename, changed length, call displacement and unwind corruption
controls failed equality. Prior two harness tests passed. The assignment
base catalogue-check reported stale research/catalogue/components.json.

The source .rela.eh_frame PC32 records select the function sections.
All seven share the target CIE bytes at 0xca6ed8 with zR augmentation.
Rebase the backward CIE distance and signed initial PC at +4 and +8.
Six complete records agree including padding. At 0xfbb39c for finish_grow
the source FDE is 60 bytes and the target 56. The source has four extra
trailing zero DW_CFA_nop bytes and its length field differs accordingly.
The comparison permits exactly this difference at that address only.

## Results and limitations

Existing dependency windows only. Associate node115-std-141e264 and its
two successors with both RPC stores. No new registry credit or gate.
This does not recover linker order, prove the higher-level map or validate
panic execution. Next compare the store caller cleanup and LSDA edges
that remain outside these seven leaf and growth functions.
