# RE-008 #3926 · Vote inputs to checked quorum

Consensus caller dependency on Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5d408d6b4782570ef9a2b8d587187deb66c7b238`. MIT probe, standard
library MIT OR Apache-2.0. Only independent Rust runs.

## Reproduce

From the repository root with work/ present, rustc 1.95.0, GNU binutils
2.42 and Python 3.12.3, run

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/vote-inputs
python3 "$d/replay.py" >work/vote-inputs.log
diff -u "$d/offline.log" work/vote-inputs.log
```

## Evidence

Change types: non-ui

Proof of change: [outer-chain](../outer-chain/README.md) stopped at the
incoming call. The [tracker probe](../../RE-010-node115-signature-votes-identity/README.md)
used checked u64 products and a 178-byte second iterator. Here votes.rs
collects keys from the first map and calls the checked policy directly,
including its widened products. The second map uses an uninhabited key.
A five-unit build with import limit 60 gives these complete FDE comparisons.

| ELF VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
| 0x36874e0 | 522 | 516 | 548/548 |
| 0x3bcad50 | 297 | 296 | 304/304 |
| 0x422e280 | 380 | 379 | 387/387 |
| 0x37cd3f0 | 292 | 292 | 316/316 |

At 0x36874ea RSI is saved for the policy. RDI addresses the two maps at
+0 and +32. The first ring scales by 32. The tree arm uses the high-bit
niche. At 0x36875b1 collection writes to rsp+80, passed with saved weights
at 0x36875bc and dropped at 0x36875c8. False skips the second map. Its
ring scales by 12, its tree calls 0x37cd3f0 at 0x36876b4 and a yielded
row reaches UD2. Stamp models width and alignment only. Empty second
keys explain the observed code, without identifying all generic users.

Runtime logs: [offline.log](offline.log) records both builds' common
object digest, inputs, frames, bytes and edges. Text offsets subtract
4096, Location offsets subtract 8192. Only 18 signed four-byte fields
are resolved as destination minus field VA minus four. Calls between
compared bodies bind by exact symbol. Both iterator Locations match.
Policy Location remains caller.rs:38:5 versus quorum_policy.rs:72:9.

Test results: Five host tests pass including equality, unknown keys,
duplicate replacement, u64 boundaries and multilevel trees. Four entry
and 18 field flips rejected. The pre-edit catalogue check failed at
tools/byte_progress.py:390 on unpinned comparison evidence.

## Limits

No new registration or gate. The collector and selected sum in this
build are 298 and 248 bytes versus 425 and 434. Drop, unwind, remaining
helpers and whole ELF identity stay open. Next check the differing
+0x127 referent of node115-dcopy-37cd3f0 through its panic literal.
