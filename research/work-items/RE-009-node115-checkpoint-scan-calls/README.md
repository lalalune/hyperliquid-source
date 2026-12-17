# RE-009 · Calls from checkpoint discovery

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

The two inlined height selectors and the standalone scan each have 14
E8 calls. records.json contains the address and target of every site.
The last in each is the unwind import. The other 39 calls go to 22 distinct
FDEs, including the same EVM marker builder in each scan. The branches
are in address order. A clone preceding an error block in the listing
does not imply it runs on a missing outer directory.

| Selector | Split site | SplitInternal::next_back | Error::msg sites |
| --- | --- | --- | --- |
| 0x25d3f20 | 0x25d4281 | 0x25fa9c0 | 0x25d406a, 0x25d465a, 0x25d4803 |
| 0x59ffa30 | 0x59ffd91 | 0x5a5d060 | 0x59ffb7a, 0x5a0016a, 0x5a00313 |
| 0x4468e30 | 0x446916b | 0x44e56d0 | 0x4468f24, 0x4469535, 0x44696e3 |

The first two split bodies and the first selector's message helper
add 1,104 library bytes. The third row was matched previously in
[the scan rebuild](../RE-009-node115-checkpoint-scan-errors/README.md).
0x4ece230 already has a [transport comparison](../RE-012-node115-tcp-client/README.md).
The names for cleanup calls describe the objects being released at these
sites. The three argument offsets are 0x60 (0x68 for the standalone
scan), 0x90 and 0xa8 from rsp. Generic drop bodies may match multiple
source types. Their bytes alone cannot distinguish the types.

Run `bash research/work-items/RE-009-node115-checkpoint-scan-calls/check.sh`
with the prior offline Rust 1.95.0 build prerequisites. This rebuilds
and checks the original Rust objects, then reuses the two function
spans identified by the reference field. The complete target FDEs are
compared with only four-byte Rust object relocation fields masked.
The verifier checks each destination, including the two pattern.rs
locations and the distinct message constructor at 0x2a020b0. The latter
references the table at 0x6444bb8 whose downcast tests the same type
constant at 0x454c30 and accesses the message at +56. The recursive
split call is internal and unmasked. A bit flip at every byte position
must fail the combined comparison.

validation.txt records offline checks in two build directories. Only
the local fixture ran. Indirect calls, complete scanner identity,
constructor cleanup and whole-binary identity remain outside these
three library matches.
