# RE-006 #3915 owner cache, splice and ring sequence

Orderbook Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
from base 706b9bd022ec2beaa0bc4943f02572185fe980f3.

## Reproduce

Run from repository root with assertions enabled
`bash research/work-items/RE-006-node115-shared-insert-return/owner-sequence/run.sh`.
See offline.log for compiler and interpreter versions, source, lockfile and
fixture digests, FDE ranges, file offsets and raw instructions at ELF VAs.
Build root and trailing whitespace removed. Only reconstructed Rust runs
natively. Static interpretation uses synthetic memory and helper replies.

## Evidence

Previously repeated-frame began at insert entry. Here the interpreter
enters [0x5911890,0x5911b27) or [0x5911b30,0x5911dc7) and follows both
direct call sites per owner to the actual insert instructions.

| Owner | Plain call | Keyed call | Insert | Ring vector store |
| --- | --- | --- | --- | --- |
| A | 0x59119d1 | 0x5911a3f | 0x58df360 | 0x5911acf |
| B | 0x5911c71 | 0x5911cdf | 0x58df790 | 0x5911d6f |

A tests order dword +216 at 0x591192e. Plain inserts append, installing
the returned index at level +40 only when the byte at +32 was zero.
On a keyed lookup miss 0x59119f6 reads the full cached tag, unlike the
byte test. On a hit the returned pointer supplies the index. Both calls
use stack arguments 448 bytes below the synthetic pre-call stack top.

The store at 0x58df50a replaces the first word of the owner's temporary
order. After tracking, 0x5911a74 and 0x5911a7b replace only bytes 4..16
with the 12-byte argument. Consequently the ring slot contains the key
pair at 0..12, the low predecessor tag at 12..16 and the argument at
16..28. The final four bytes retain their old contents. The second owner
shows the same flow at +0x2a0 and its insert at +0x430.

## Implementation and comparison

OwnerState::place in src/node115-priority-three/insert-return/src/splice.rs
joins these decisions to InsertFrame with spare storage. Four calls per
fixture use plain, keyed miss, keyed probe and plain. Cross 0/2/4 initial
vacancies, all three ring heads, cache flags 0/1/256/4294967297, probes
0/1/miss and total 0/max. Noncanonical flags test operand widths only.
Compare returns, header scalars, totals, level, four slots, three complete
ring entries, emitted journal and retained frame regions after every call
without masks. Also assert tracking arguments and stable buffer pointers
in the interpreter.

## Results and limitations

1728/1728 returns agreed including 864 keyed and 144 wrapped writes.
72 single-bit changes rejected. Both optimized archives agreed and 17
Rust tests passed. Ring-full rejection is a Rust boundary control.
Level lookup, maintenance, derive, successor, tracking, diagnostic and
copy are hooks. No intervening stack clobbers by hooks, growth, panic
effects, native target execution, compiled identity, registry or gate
claim. Next follow 0x4e188f0 through a real cursor advance to the
keyed insert instead of supplying the successor reply.
