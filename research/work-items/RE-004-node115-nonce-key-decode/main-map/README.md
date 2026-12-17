# RE-010 #3914 · Main agent map inside AgentTracker

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1aa9bc8e06f129ecc1d89c92693a35e2b0d7fd97.
Run `bash research/work-items/RE-004-node115-nonce-key-decode/main-map/replay.sh`
from the repository root. offline.log records tools, hashes, FDEs and
selected instruction bytes at ELF VAs (.text offsets subtract 4096).
The replay includes main-value and its prior offline checks.

## From both parents to the insertion result

The tracker-fields and positional-parent packets identify the field.
0x1ed17f0 and 0x1ed1b05 both call the array reader at 0x1e363c0.
Its 0x2b52620 loop calls 0x1dd6940, which decodes the user at
0x1dd6a90 and main value at 0x1dd6bae. It checks the body and close
before producing tag 1, user at +4 and 32 value bytes at +24.

The loop receives the pair at rsp+0x50 and moves user and value to
rsp+0x8c and rsp+0xb0. The wrapper at 0x2b6bff0 copies the user
into the RCX input for 0x26f4f20 and passes the value through R8.
Candidate index shifts by six. Equality compares bytes [40,56) and
[56,60) with the user. MOVD zeroes the high lanes before PCMPEQB,
so the combined mask must be 0xffff. Miss appends value, hash and
user and returns zero at +8. Hit exchanges the first 32 bytes and
returns one at +8. At 0x2b5272e this leads to a 13-byte duplicate
key diagnostic. The failed map never escapes.

## Results

Before this change the main field was supplied by callback. Now
sequence/pending/main_map.rs joins ordered user rows, reverse rows,
nonce sets and pending clocks. The independent release probe checks
both parents and consumed extent against static expectations. 20,493
cases agree. On 20,480 byte sweeps, truncating to the first 16 or
last four user bytes, using agent identity or allowing replacement
changes 4,080, 16,320, 20,400 or 80 outcomes respectively. The first
depth-five object fixture expected a duplicate but got Pending Open
DepthOne. The pending pair occurs first and needs another level.
That negative case remains in check.py. Full sweeps use depth six.
26 tests passed per profile, including malformed duplicate precedence.

Only reconstructed Rust executes. No byte comparison, relocation
closure, normalization, runtime claim or gate requested. Native hash
state, cleanup, exact error payloads, ignored members and extra agents
remain open. Next trace the extra-agent loop 0x2b56ae0 to 0x1dc79c0.
