# RE-001 #3929 · Which cleanup do the other two fee readers call?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs and exclusive ends. Baseline e1cf747173 plus the
[fee reader inventory](../RE-001-node115-l1-fee-tracker/).
Static comparison of two previously held vendored-crates FDEs
allocated to fees. No new first-party member, helper or gate credit.

## Evidence

The preceding [graph](../RE-001-node115-l1-fee-tracker/edges.log)
found 0x329f6a0 and 0x451a350 calling 0x30673b0. Its two optional
trial reads select 0x451b950, whose field +183 reaches 0x31d8560.
The readers select visitor bodies 0x2f95c80 and 0x2f919a0 respectively.
Both have direct calls to 0x36a5440, which references FeeRateMapSerde
at 0x79d4bf and the newtype reader at 0x2f58790. The trial expectation
at 0x6462940 names three elements. The adjacent logic references
an Expected method at 0x5c4f180 via the table at 0x64624d0.

The two reader objects have the same unlinked bytes as 0x4a06570 and
0x48c18d0 in the previous experiment. One object comparison against
each distinct ELF interval is counted. The challenge was distinguishing
the six error calls in each. At 0x30273d0+25, 48 83 c7 08 passes
the address of the error field. The other readers reach 0x48736b0
and load the field instead. The previous model fails at offsets 26
and 27 in this helper in both comparisons.

[build.sh](build.sh) applies the earlier
[drop-address experiment](../RE-002-node115-rmp-cleanup-link/) inside
the generic decode module in a temporary copy of rmp-serde 1.3.0.
It adds a probe outside the readers, retains two function addresses
and makes one harness call. No change to decoder logic. With address
uses in exercise_all alone, 16 codegen units retained the value load.
One unit retained the address form but inlined the readers. These
observations motivated the probe location. The original compiler
context and source remain unknown.

[trial.py](trial.py) follows the actual object relocations into
the 56-byte destructor and its 209-byte I/O callee at 0x3025e80.
It verifies all seven entries at 0x659474, the sdallocx slot at
0x64df4a0 and four references to that slot plus one unwind reference
in the I/O callee. The earlier helper matches receive no extra credit.

| FDE | Bytes | Raw equal | Equal outside fields | Fields | LSDA sites | Dispatch entries |
|---|---:|---:|---:|---:|---:|---:|
| 0x30673b0..0x3068fcf | 7199 | 6902 | 6891 | 77 | 12 | 530 |
| 0x31d8560..0x31d99bc | 5212 | 4906 | 4896 | 79 | 10 | 472 |

[census.json](census.json) contains raw sides, masks, destinations,
unwind and helper comparisons. Each reader has 18 matching helper
groups including numeric dispatch and the formatter. [offline.log](offline.log)
records both builds' common result. Only four-byte PC32, PLT32
and GOTPCREL operands are excluded. Changing each one by one bit
alters its resolved destination while retaining masked equality.
Three mutations outside fields per body fail. The verifier also
checks dispatch addends against instruction boundaries. Recursive
references beyond these helpers, other indirect paths, source
identity and independent ELF placement are open. Next check the
FeeTracker drop at 0x4875820. The 8,918 proposed first-party
members stay unchanged.

## Replay

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU binutils 2.42. Two independent offline
ThinLTO builds with the prior rates model, locked dependencies,
16 codegen units and overflow checks. No captured code runs.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-trial-cleanup
bash "$p/build.sh"
python3 "$p/trial.py" >work/fee-trial-cleanup.log
cmp "$p/offline.log" work/fee-trial-cleanup.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
