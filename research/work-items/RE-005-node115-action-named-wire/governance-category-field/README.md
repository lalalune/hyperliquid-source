# RE-005 #3912 · Proposal category field

Action-wire, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399. Static observation
and independent Rust for the field excluded by action-wire-gov-vote-codec-115 and
stubbed in tools/re015_signed_action_rmp_115.py. No imported files changed.

## Reproduce

From the repository root run
`bash -o pipefail research/work-items/RE-005-node115-action-named-wire/governance-category-field/test.sh`.
Versions and offline builds are in tests.log (workspace path removed).
Regenerate field.asm with
`objdump -d -Mintel --start-address=0x245a590 --stop-address=0x245a938 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'`.
The existing Python instruction model reads ELF data only. No native node execution.

## Evidence

target.log binds four .eh_frame extents by SHA and checks two direct calls
at ELF VAs 0x2407f92 and 0x241d626. In [0x245a590,0x245a938),
RSI+27 selects a fixstr key when nonzero. Both paths zero-extend DL
and dispatch via signed offsets relative to 0x5ed144. The four landing
sites write separate markers and payloads. The shared return writes
0x8000000000000004 through RDI. Ten slow paths call 0x231e050 with
length, additional bytes, alignment and element size. The model checks
those arguments and grants exactly the request, without moving memory.
The log lists tag, mode, hex suffix and zero-room requests (length, extra).
Modes 2 and 255 probe the predicate only. No validity claim for those modes.

## Implementation and comparison

Before, src/node115-governance-codec/src/lib.rs had three passing tests and
only emitted standalone names. append_category_field now handles the key
and appends to existing output. Its typed argument excludes undefined
jump-table indices. Debug and release with the existing lockfile each
passed 4 tests, including 416/416 prefix and wire checks across 0..25
spare bytes. Five one-bit changes altered output. The first attempt at
0x245a6ff had no effect because the store at 0x245a716 overwrites the
first two bytes of the preceding store. Both outcomes are replayed.

## Results and limitations

No allocator failure, native ABI, compiled identity, relocation or whole
component claim. No normalization or gate request. Next integrate the
real field into the 0x2407d40 static model and check nonce ordering and
propagation at the caller's error exits.
