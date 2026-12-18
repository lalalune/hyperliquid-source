# RE-001 #3906 · SpotClearinghouse set-valued map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 98d620e7ae. Can the pmr model explain the two set cleanup
loops in the [foundation inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)?

## Evidence

ELF virtual addresses, half-open .eh_frame extents. [sets.py](sets.py)
checks the calls, instruction operands and target data.

| Format | Caller / call | Visitor | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| MessagePack | 0x19f5700 / 0x19f58e3 | 0x27dc7f0..0x27dcc0a | 979/1050 | 978/978 |
| JSON | 0x2d84360 / 0x2d84451 | 0x27ed530..0x27ed87a | 780/842 | 778/778 |

The MessagePack caller is reached at 0x197b2e4 and 0x197dba7 from
0x197a6c0, which loads the pmr/soh SpotClearinghouse field string at
0x197d320. The JSON caller is reached at 0x1eef599 from 0x1eeeca0.
The JSON element function calls 0x1e2f110 at 0x1dd852b. This set
reader, the two visitors and drop 0x2476150 all call 0x2444c50.
That iterator reads the leaf count at +98 and frees 200-byte internal
nodes. At 0x27dc80c the hint cap is 21845 (1 MiB divided by 48,
rounded down). At 0x27dca28 and 0x27dcaa6 cleanup reads a tree
at +24 and advances 48 bytes. Both readers reference duplicate key
at 0x5f7454.

## Implementation and comparison

The [RE-008 pmr field](../RE-008-alt-state-type-decoders/harness/state/l/src/spot_evm.rs)
suggests User and BTreeSet<Token>. [The probe](src/lib.rs) uses these
types with the wave5 SmallMap reader. This is an inference about the
field and key, supported by the row layout and compiled helper matches.
With six codegen units and only the deserializers the MessagePack and
JSON sequence bodies were 894 and 651 bytes. Adding a consuming set walk
gives 1050 and 842. With that walk and ten units they were 807 and 575.

Two clean builds give two relocation-qualified comparisons and zero
raw matches. 1759/1892 bytes agree raw and 1756/1756 outside the 34
four-byte PC32, PLT32 and GOTPCREL operands with addend -4. The
[census](census.json) preserves source and target hashes, displacements,
destinations, CFI and 120 matching LSDA bytes. Opcode, cap, tree offset
and stride changes fail comparison. Redirecting the builder survives
masking and fails the destination check.

The [log](offline.log) checks five more bodies outside fields, including
the 2994-byte MessagePack row reader, tree iteration and drop, vector
cleanup and growth. They get no window credit. The JSON row is 1287
versus 1077 bytes and the builder is 902 versus 742. Next isolate the
JSON set reader to test inlining. Full helper, data, vtable, personality,
CIE and ELF identity remain open. No gate change.

## Reproduce

Run from the repository root on Linux x86-64. This prints versions,
builds twice offline with locked dependencies, rustc 1.95.0, overflow
checks and ThinLTO and checks both object sets. Static only.

```sh
p=research/work-items/RE-001-node115-spot-pmr-27dc7f0
bash "$p/check.sh" >work/pmr-check.log
cmp work/pmr-check.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
