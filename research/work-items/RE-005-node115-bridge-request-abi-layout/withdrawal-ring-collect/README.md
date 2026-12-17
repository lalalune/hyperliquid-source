# RE-005 #3917 bridge ring collection on promotion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 1fd499ab19056eec5f10efa7d8e2bcdb93e9f369.

## Reproduce

From the checkout run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-ring-collect/run.sh`.
Requires Python with Capstone, GNU nm and rustc as logged. Only synthetic
Rust executes. Source hashes include the crate defining WithdrawalRow.

## Evidence

Change types: non-ui
Test results: 19,323 valid deque snapshots including 9,361 splits matched 68,041,064 bytes, length and capacity.
Proof of change: collect.rs isolates the IntoIter to Vec specialization underlying slots.rs promotion. Previously the collector was inlined in the independent update and no copy loop comparison existed.
Runtime logs: [offline.log](offline.log)

The promotion caller at 0x3884ae0 passes a 32-byte deque snapshot via
RSI at 0x3884b0c (e8bf0e5400). FDE and file offsets are logged.
The collector at 0x3dc59d0 bounds length by isize::MAX / 104, computes
the available suffix from capacity minus head, and copies up to that
count before moving the wrapped remainder from the base pointer.
The latter peels length modulo four then advances by 416 bytes. The
oracle joins physical slot slices, including partial rings and zero
capacity. Zero-length and short inputs test the dependency independently
of the promotion threshold.

## Comparison and limits

Both fat LTO builds agree. The full function differs (1010 versus 1024
bytes, ordinary object 1038). The local direct handle_error and free
calls differ from target indirect error and sized release sequences.
No masks, relocation edits or helper closure. Two instruction-aligned
rust-alloc candidates for controller review only, with compiler hex,
offsets relative to both entries and source digest in the JSON lines.
0x3dc5a90..0x3dc5b24 and 0x3dc5b45..0x3dc5d77 match 148 and 562
bytes respectively, each rejecting a mutated opcode. The intervening
empty path includes a different branch displacement. No full function,
first-party or milestone credit. Next resolve conditional store updates
at 0x368b478 and 0x368b537.
