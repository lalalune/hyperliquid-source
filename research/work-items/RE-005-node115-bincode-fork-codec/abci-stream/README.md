# RE-005 | Paired ABCI stream greeting on the fork slice API

Component serialization, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9e969ac20cbab58b5eb89b0c2060b0d2a41bca87.
Change types: non-ui

## Reproduce

    bash research/work-items/RE-005-node115-bincode-fork-codec/abci-stream/check.sh

Runtime logs: check.log contains build versions, hashes, unmasked FDE
disassembly, table bytes and offline test output from the repository root.
Work files use work/serabc. No captured execution or socket activity.
Proof of change: before.log shows the missing AbciStreamGreeting import on
the inner-codec revision. src/bincode-fork/src/abci.rs now pairs the
six branches with the earlier GreetingHash reader and writer.

## Evidence

All addresses are ELF VAs. The .rodata VA equals file offset at 60c07c.
The signed relative entries select 2ceaf49, 2ceb071, 2ceb051, 2ceb061,
2ceb041 and 2ceb0e7. Changing the second displacement fails the recorded
target comparison. At 2ceaf1a the selector uses 2cd79c0. Above five,
60f800 supplies the 18-byte name, 450980 the allowed range. Zero calls
232bd60 (length from 2cd7ac0, checked charge at 232bd96 before remaining
length at 232bdd5), then 2cd7ac0 and 2ce1dc0. The sibling abci-hash
packet covers that child. One takes three separate reads whose outputs
are placed at +18, +8 and +10 (hex) by 2ceb0d6..2ceb0de. The other
four consume no payload. 232b89d sizes via 2cd6aa0 and 232b91a writes
via 2cd6de0. Offsets 98 and 18/8/10 are visible at 2cd6ea8 and
2cd6fc7/fe5/7007. Field names express layout only.

## Results and limits

Test results: 92 fork tests per profile, three greeting encoder and three
net-utils stream tests passed offline. diff.rs reads the frozen independent
RE-017-node115-greeting-encoder-source schema.tsv via the actual net-utils
re-export of the fork. All 26 full messages match both encoders, sizing
and consumption. All 18817 cuts fail each direction. At limits 0..7000 the
two readers agree on acceptance, errors, charge and suffix in 182026
complete-input cases (160737 accepted). Four unit tags also retain suffixes.
Two malformed inputs distinguish the implementations. For the first bad
limb the fork charges 96 versus 72. A bad fixed field reports Usize versus
U64. See abci-hash for native justification. The frontend owner should
consider reusing these grouped and fixed readers after checking caller ABI.

The comparison shares scalar code. No native execution, byte comparison,
normalization mask, map canonicalization, indirect closure, transport
integration, registration or full gate claim. Next check the native map
normalizers at 2dafd30 and 2318520 for duplicate selection and ordering.
