# RE-009 #3923 · Outcome cleanup in the post-block rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `a71d1426062e731e087b2b4ac638b9bbdc621b42`.
Does the cleanup at ELF VA 0x5636f80 use the reply layout of the
[ABCI batch runner](../RE-009-node115-abci-batch-runner/README.md)?
The existing comparison of this row in the differing-callees shard
leaves both destinations open.

## Evidence

[verify.py](verify.py) checks 18 direct calls in complete FDEs.
The paths start at 0x5a04e40 and 0x5a06600, cross the end-block
functions 0x54897e0 and 0x5486720 and reach 0x5605ee0 and 0x5601e50,
respectively. Each of the latter calls the 60-byte row cleanup twice.
They also call the [post-block wrappers](../RE-017-abci-postblock-keys-115/README.md)
at 0x5601be0 and 0x5601970. Both wrappers have a separate direct edge
to 0x563a9c0 from their exception paths, at 0x5601e1a and 0x5601baa.

The wrapper stores put 40 bytes at +0xf0 and 20 bytes at +0x118.
These stores support a plain 20-byte field after the result. The batch
probe's optional address would require 21 bytes. Destruction alone cannot
distinguish the two. The row destructor passes the input to 0x5632f20.
It then advances by 0xf0 and tail jumps at 0x5636f9d to 0x563a9c0.
The landing pad makes the same adjustment and calls the same destructor
at 0x5636faf before resuming the unwind.

## Implementation and comparison

[reply.rs](reply.rs) adapts the MIT [probe types](../RE-009-node115-abci-batch-fold/probe/up.rs)
to a 304-byte row. The names, address interpretation and plain payloads
are inferences. The enum models destruction and size. Its tag names
do not imply wire names.

| Complete FDE | Raw equal | Outside fields | Placed | Unwind |
| --- | ---: | ---: | ---: | --- |
| [0x563a9c0,0x563ab51) | 385/401 | 381/381 | 401/401 | equal, no LSDA |
| [0x5636f80,0x5636fbc) | 49/60 | 44/44 | 60/60 | CFA padding difference, equal LSDA |

Both builds reproduce complete STT_FUNC sections, symbols, relocation
records, frames and switch targets. [bodies.bin](bodies.bin) holds the
unmodified outcome and row code in that order. [census.json](census.json)
holds the raw differences, every four-byte field and its destination,
both frame comparisons, the caller bytes and case destinations.
All 401-byte FDEs were searched and just one matched outside fields.
The parent comparison receives no new credit.

The outcome references one PC32 table at 0x928714 and four GOTPCREL
fields reaching 0x635de30 through slot 0x64df4a0. The parent has four
PLT32 fields. The checker verifies the machine operands before placing
them, the local symbol for both uses of the child, the resume PLT entry
and the Rust personality at 0x5cad7b0. It places all 16 PC32 case
entries separately and requires instruction boundaries. Tags 4 and 5
share a target. Tag 12 selects the vector of strings. Moving that vector
to tag 13 preserves the entire normalized function but fails the table
check. Halving the tag 3 stride from eight to four changes the code.
One codegen unit yields only 381 bytes. Each single-byte mutation of
both native bodies fails comparison or placement.

## Reproduce

Run from repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and Rust 1.95.0 (LLVM 22.1.2). The runner builds the locked
vendored dependencies of src/node115-risk-spot-keyed-refresh offline
with four jobs in a temporary directory. Only tikv-jemallocator 0.6.0
is passed as an extern. Rustc emits library objects with edition 2024,
PIE, opt-level 3, overflow checks and five codegen units. Neither the
objects nor the captures are executed. [offline.log](offline.log) is
the replay output. Pass --write to regenerate the two evidence files.

```sh
d=research/work-items/RE-009-abci-postblock-outcome
rustfmt +1.95.0 --edition 2024 --check "$d/reply.rs"
python3 -Bu "$d/verify.py" >work/outcome-replay14.log
cmp work/outcome-replay14.log "$d/offline.log"
python3 -B -m unittest tests.test_abci_postblock_keys115 tests.test_abci_round_outcome_map_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For first registration run `bash "$d/register.sh"`, `make catalogue`
and `make verify catalogue-check`.

## Results and limitations

The only new window is rust-core under the ABCI
[mapped inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv).
The exchange end-block path produces the rows. This adds no first-party
bytes and makes no source-module ownership or gate claim. The prefix
destructor is a six-byte external boundary versus 4,379 target bytes.
The allocator body, ultimate data, linker layout and other functions
remain open. Next compare the 90-entry dispatch of 0x5632f20 against
the input drop 0x5b1d0f0 in the [round map](../RE-009-node115-abci-round-outcome-map/README.md).
