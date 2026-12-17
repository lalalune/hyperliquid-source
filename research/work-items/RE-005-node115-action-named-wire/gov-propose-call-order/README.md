# RE-005 #3912 · GovPropose field order and failure exits

Action-wire on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 016ecc764dbf4951b64fbe938efef13ec4246e26.
Static, synthetic, offline. No captured executable was launched.

## Reproduce

Run `bash research/work-items/RE-005-node115-action-named-wire/gov-propose-call-order/test.sh`
at the repository root. tests.log records versions and results with the
workspace prefix removed. Recreate caller.asm via
`objdump -d -Mintel --start-address=0x2407d40 --stop-address=0x240811d artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'`.
probe.py reuses the repository's RE-015 Python evaluator without modifying it.
It compares the instruction model with a prediction that inserts the category
at the recorded stub offset. The tag key and variant are synthetic arguments,
chosen to match action index 49. They are not constants recovered from this FDE.

## Evidence

target.log starts with ELF VA extents from .eh_frame and raw body hashes.
In [0x2407d40,0x240811d), 0x2407f87 loads the category byte from +0x59
after description. The direct call at 0x2407f92 enters 0x245a590 with the
serializer in RSI. Only a first result word of 0x8000000000000004
continues to the nonce load at +0x50 and call at 0x2407fb3 to 0x2459630.
Both error branches copy three words at 0x2407fe4. String helper errors
instead package a tag and two registers at 0x2407fc3. See the sibling
governance-category-field packet for table and growth branches.

Before, RE-015's signed action model recorded category arguments but emitted
no field bytes there. For tag 0 and case 0 the prefixed lengths change from
61 to 73 in array mode and 124 to 145 in map mode. The wire rows record mode,
category, case, title and description lengths, nonce and exact body hex after
removing the checked XYZ prefix. Case zero uses zero chain ID. Otherwise the
32 little-endian bytes start at the case number and increase by one. Chain
selector is (case + category) modulo four.

## Implementation and comparison

The Rust test src/action-wire/tests/gov_propose.rs checks the existing
UserSignedAction encoder on all 80 bodies and round trips them. Reader
controls truncate before nonce or change category case. These reader checks
do not establish target decoder behavior. The Python replay checks 160/160
successful serializations with zero or 2048 spare bytes, including
31/32 and 255/256 string transitions and all unsigned nonce widths.
The existing model checks reserve contracts and substitutes memcpy and
exact growth. It does not simulate allocation failure.

For each wire row the probe substitutes a synthetic error before each of
7 array or 9 map calls, checking prefix, full result, stops, input preservation
and saved registers (640/640). Example fault rows give mode, zero-based
call index, target VA, surviving bytes and result. Category failure stops
before nonce. Nonce failure retains category. This establishes propagation
only. The category writer itself has no observed normal error return.
Four independent in-memory bit changes to field offsets and success branches
were detected, including a result-only mismatch at 0x2407fbc.

## Results and limitations

No mismatch required a production change in action-wire. No normalization,
compiled Rust identity, allocator, unwind equivalence, signing or component
gate claim. Next trace the second category caller at 0x241d626, which reads
a dword at +0x78 and has a different predecessor and final field order.
