# RE-005 #3917 bridge paired withdrawal ring searches

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 751a135951c21b7e2a806dae86f068d6976a3bd6.

## Reproduce

From checkout root run `bash $R/run.sh`.
The log combines both streams with checkout prefixes and trailing
spaces removed. Versions, flags and input hashes appear in the script
and log. Only the independent synthetic Rust probe runs.

## Evidence

Change types: non-ui
Test results: 19 tests per Cargo profile. 28,600 cases matched 3,346,200 bytes at each of opt 0 and 3 including 5,566 paired hits. Two linked builds matched 1,551 of 1,551 target bytes.
Proof of change: src/node115-bridge-request-abi/src/pair.rs and lib.rs replace a supplied pair membership bit on the ring/ring branch with both actual searches and a logical index resolver.
Runtime logs: [offline.log](offline.log)

ELF VA 0x44d763b calls 0x455a430 on the outer collection. A low-bit
miss or out-of-range index cannot yield the nested collection. On the
inner ring path 0x44d77b2 calls 0x45541a0. Zero rejoins 0x44d76b9,
otherwise 0x44d77c0 writes 0x94. The tracker uses the same bodies at
0x368b197, 0x368b25c and 0x368b3d5. See withdrawal-lookup-pairs
for the two native key origins and withdrawal-vacancy-budget for
the distinct internal miss path. Address bytes at +8 precede the
unsigned word at +0 in comparison order. Strides are 104 and 96.

The probe passes ring_positions to prepare_withdrawal and on hits
applies history to a fresh resolved primary store. It checks the
selected key and auxiliary words. The independent linear oracle
checks both search results including insertion points, resolver
laziness, chosen indices, selection and every output byte. It spans
lengths 0 through 11 and all eleven head positions with opposing
wraps, shared addresses, word ties and address transitions.

## Comparison and limits

Controller candidates in [records.json](records.json) use decoded
byte offsets in [linked.hex](linked.hex), compiler output only.
Classify conservatively as rust-alloc generic specializations reached
from bridge with a reconstructed comparator. Nested at 0x45541a0
is 812 bytes at offset zero. Outer at 0x455a430 is 739 at offset 812.
Full target FDEs and linked symbol sizes and FDEs agree. The crate
and isolated module emit identical relocatable code. GNU ld places
the isolated functions and the memcmp slot at 0x64dfb50. All ten
GOTPCREL relocations resolve without masking. Moving that slot by
eight changes all ten displacements. Entry, operand and last byte
corruptions fail for each body. The import is unversioned in the
probe and versioned on target. Runtime resolution remains open.

Only key access is modeled. Opaque value words never become pointers.
Tree paths, mutation of the enclosing native buffers, clone and
cleanup, caller byte identity and full acceptance remain open.
No gate requested. Next verify the selection clone handoff after
0x368b4c5 against the primary ring layout.
