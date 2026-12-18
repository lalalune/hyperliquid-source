# RE-001 #3906 · Optional-string vote map sequences

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3dc4885888. Which vote arms reach the two 614-byte readers?
Can one compiled layout explain both while preserving the differences
in their operands?

## Observations

[options.py](options.py) checks ELF virtual addresses against the
target digest. At 0x2943548 the object path in 0x2943460 calls
0x1df0720, which calls the identifier reader 0x287e450 at 0x1df07cf.
An adjacent arm calls the reader with the SetReferenceOracleConfig
derive label at 0x2944c84, supporting the VoteGlobalAction attribution.

The identifier reader references 114 strings at 0x643f1a8. Separately,
its two-byte and one-byte XORs combine with OR and branch on equality
to the byte stores below. The dispatch compares against 114 at
0x294355d. At 0x29435de it loads the base 0x5fe344 for a table of
signed four-byte offsets. The checker verifies the three labels,
their independent comparisons and stores, the jump-table entries
and the direct calls in the selected arms.

| Tag | Test → store | Index | Arm call → dispatcher | Visitor call |
|---|---|---:|---|---|
| ggg | 0x287e70a → 0x287e8e9 | 100 | 0x2944c13 → 0x2d98c00 | 0x2d98cf1 |
| iii | 0x287e73c → 0x287e90d | 102 | 0x29439f8 → 0x2d67a00 | 0x2d67af1 |
| ppp | 0x287e7eb → 0x287eb3b | 109 | 0x29437d3 → 0x2d67a00 | 0x2d67af1 |

| Visitor FDE [start, end) | Tuple → option | Grow slot | Builder |
|---|---|---|---|
| [0x27dd250, 0x27dd4b6) | 0x1dcc7f0 → 0x22a5e00 | 0x64e6528 | 0x2dacee0 |
| [0x27fac30, 0x27fae96) | 0x1de3940 → 0x22a7380 | 0x64e6670 | 0x2da67e0 |

Both option paths call the string reader 0x1e41b20 and error
helper 0x1d77b20. Both growth slots resolve to 0x43bc3d0.
The tuple tables at 0x6421738 and 0x64212b8 both point at
0x26a13d0 in slot +24, expecting a tuple of size two. The
visitors share pair and vector cleanups 0x277c0d0 and 0x277d7d0
and custom error 0x2e322d0 with `duplicate key` at 0x5f7454.
At visitor offset +0x160 the cleanup loop advances 48 bytes.
JE at +0x170 skips a zero-capacity key, while JLE at +0x182
skips a nonpositive capacity word for the optional value.

## Reconstruction and comparison

[src/lib.rs](src/lib.rs) instantiates wave 5 SmallMap with String
and Option of String. The additional tagged context is a build
choice. Including a second map with an optional RE-008
UnvalidatedString value at eight units yielded 597-byte visitors
and missed the signed cleanup test. The single map at eight units
reproduces both FDEs. This supports a layout inference. The vote
meanings and exact wrappers remain unresolved.

**One distinct source body, two disjoint target extents.** The
614-byte [object pool](bodies.bin) stores that body once. Both
[census records](census.json) reference offset zero. Each has
568/614 raw-equal bytes, 566/566 equal outside 12 four-byte
PC32, GOTPCREL and PLT32 fields with addend -4, and 24 matching
LSDA bytes. Neither is raw-equal. The two target hashes differ.
Operand indices 0, 1 and 4 have distinct destinations. Exchanging
the target bytes passes the masked comparison and fails each
destination check. The two calls for iii and ppp contribute only
one target window. No extra credit for helper comparisons.

Two clean builds reproduce the records with CFI and LSDA. The
checker rejects both one-byte shifts, entry, stride, both cleanup
branches and final call mutations, plus each masked redirection.
[offline.log](offline.log) retains the hashes, raw metrics and
linked displacements.

## Gaps

Both 919-byte tuple readers compare outside their fields. The
compiled option decoder is 350 vs 354 bytes and the builder is
711 vs 435 at both sites. peek_error remains 207 vs 102. These
differences preclude claiming identical helper graphs. Other
transitive calls, source data, CIEs and final placement remain open.
Next isolate the optional string wrapper that restores the 354-byte
value reader without losing the visitor. No gate or denominator change.

## Reproduce

From the repository root on Linux x86-64 with locked dependencies
cached. [check.sh](check.sh) uses rustc 1.95.0, ThinLTO, overflow
checks and saved objects. Passing a directory containing builds 1
and 2 replays them. Neither probe nor capture is executed.

```sh
p=research/work-items/RE-001-node115-vote-string-options-27dd250
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/vote-options-replay.log
cmp work/vote-options-replay.log "$p/offline.log"
```
