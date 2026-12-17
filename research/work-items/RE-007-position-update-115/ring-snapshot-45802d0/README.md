# RE-007 #3916 position snapshot and wrapped visits

Risk, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base cd46a299155fc84fc63c8dbc1a651ae9ae04e38a modeled union via logical
maps. Independent MIT Rust in src/node115-position-transition/src/ring.rs
now models the two physical ring inputs to traversal.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/ring-snapshot-45802d0/replay.sh`.
[Offline log](offline.log) records hashes, versions, FDEs, raw instructions,
locked Cargo tests and corruption outcomes. Only reconstructed Rust runs.
No changes to dependencies or lockfile.

## Evidence

ELF VAs, .text file offsets VA minus 4096. In FDE [4205f50,42065c8)
0x4205f70 compares zero against capacity. Signed overflow selects the tree
sentinel 1<<63. Otherwise 0x4205fb0 calls 0x45802d0 with destination
as RSI and stack result as RDI. This connects catalogue node115-rsc-45802d0
to the position caller. The layout-equivalent catalogue type alone
does not establish the row's type.

Within [45802d0,45808ab) the length limit at 0x45802ee bounds 72*n.
On successful allocation or empty input, capacity equals n and head starts
at zero. 0x4580353 splits at the physical end. For valid dimensions
0x45803bd divides the aligned byte difference by 72 via shift and modular
inverse of nine, so total equals n. Thus 0x45803d2 skips growth and
0x45804c1 branches to 0x4580573. Two loops copy the first segment and
then wrapped prefix. The four output words at 0x45807a4 feed the stack
iterator at 0x4205fb5. The residual iterator instead takes the original
source descriptor at 0x42062c6. Both advance before testing dword 2
at entry +8 (0x42060e9 and 0x42063e9).

## Comparison and gaps

check.py evaluates decoded split expressions, both copy bodies and both
cursor updates against probe.rs. It supplies loop counts from the split,
normal-path base registers and non-marker inputs. It does not interpret
allocator calls, loop branches or the whole function. Empty shapes check
Rust output only. All 729 valid shapes through capacity 12 passed, including
30,303 distinct word comparisons across cases. Changing wrapped remainder
or shifting the Rust prefix by one failed. 18 tests per profile include
marker and invalid-dimension controls. Initialized spare slots and dimension
rejection are model choices. No tree, allocation failure, compiled comparison,
normalization, two-build identity, new registration or gate claimed.
Next resolve removal direction and head changes at 0x3ce5db1.
