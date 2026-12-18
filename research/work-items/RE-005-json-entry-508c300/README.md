# RE-005 #3912 · Which map entries preserve their payload calls?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 69bba5c980. Action-wire investigation with three Serde dependencies
allocated to foundation / vendored-crates. The question is whether the
VoteGlobalAction jj and u builds supply the specialized JSON entries and
the text-pair collector seen in this copy of the node.

## Evidence

[census.json](census.json) and [object text](bodies.bin) cover three
complete .text FDEs, all relocation-qualified, zero raw-equal functions.
ELF VAs, ends exclusive. The [log](offline.log) includes negative controls.

| Target extent | Target call site | Raw equal | Equal outside fields |
|---|---|---:|---:|
| 0x508c300..0x508c531 compact u8 | 0x5123a66 | 519/561 | 513/513 |
| 0x509b450..0x509b5a8 pretty u8 | 0x535fd94 | 311/344 | 308/308 |
| 0x500c2d0..0x500c984 compact text pairs | 0x5087320 | 1641/1716 | 1616/1616 |

### Decimal entries

The compact VoteGlobalAction at 0x53affb0 selects jj at 0x53b0fdf,
calls 0x51239f0 and reaches 0x508c300. The compact entry writes a comma
at 0x508c338 when needed and a single colon at 0x508c39e. The pretty
entry calls 0x510d230 at 0x509b463 and writes colon-space at 0x509b492.
It is also reached from a margin tier serializer. Its specialization comes
from the compiled pretty jj arm. The [node's pretty jj writer](../RE-005-tagged-jj-51215f0/)
inlines this conversion. The compact and pretty compiled parent writers
are 274 and 569 bytes. Neither reproduces the compact 293-byte parent.

0x508c3a9 and 0x509b4a0 load one byte. For values above 99, multiplication
by 41 and a 12-bit right shift yield the hundreds digit. Subtracting
100 times that digit leaves the index for the last two digits. Values
below ten use OR 0x30 directly. The verifier checks all 256 values against
decimal text, including 9/10, 99/100 and 255. Both instructions in each
body that address digit pairs resolve to 0x91b2fc. All 200 bytes agree
with the corresponding linked symbol, including both endpoints.

### Compact text pairs

VoteGlobalAction u at 0x53b1db1 and Hip3DeployAction setFundingMultipliers
at 0x519d2a7 both reach 0x512fb60. This writer calls 0x509a2b0 at
0x512fbc5, then 0x50871b0 at 0x512fbd6. The latter calls the measured
collector at 0x5087320. Other callers of 0x50871b0 use oraclePxs and
externalPerpPxs at 0x53d1672, 0x53d169c and 0x538227c. The collector
steps through the tree at 0x5137a30 and escapes text through 0x50a3510.

The 12- and 16-unit builds match the entry at 0x50871b0 but their u
collector is 2,968 bytes. In the original three-unit Project model the u
writer is 766 bytes and calls the correct collector directly. Sharing
L1Map<Text, Text> with the three oracle fields in the scratch Rust model
yields a 293-byte writer, 581-byte entry and 1,716-byte collector, all
matching outside their own fields. The replay follows the compiled u
symbols through both calls and checks the entry's operands. The tag
helper at 0x509a2b0 differs in this build and has a separate
[comparison](../RE-002-node115-thinlto-wave4-census/).
The Hip3 writer still measures 766 bytes but its distinct collector
symbol has the same bytes and matching immediate callees. One target
collector is counted. The experiment establishes a sufficient JSON
model. Original wrapper types and other serializers remain uncertain.

## Implementation and comparison

[build.sh](build.sh) uses the [Project iterator](../RE-005-map-collectors-50548f0/)
in the RE-010 harness. The decimal entries agree across 12 and 16 final
codegen units. Two independent three-unit builds with the oracle change
agree on the collector. All linked sizes, CIE records and CFI instructions
agree with the target, without LSDA. The 46 four-byte fields all have
addend -4. All 34 PLT32 calls and both panic GOTPCREL pointees match
compiled destinations outside nested relocations. Two other GOTPCREL
references use the memcpy import. Eight PC32 references cover four
digit-pair loads, two panic literals and two source locations checked by
path suffix and line/column. No vtable reference was identified. The
verifier rejects each omitted mask, single-byte XOR-1 change, truncated
body and one-byte extension. No helper or caller registration.

## Reproduce

From the repository root on Linux x86-64 with fresh output directories,
rustc and Cargo 1.95.0, GNU binutils 2.42, Python 3.12.3, pyelftools 0.33
and Capstone 5.0.7. Locked offline release builds use ThinLTO, overflow
checks, 16 dependency units and at most five jobs. No executable is run
from the captures or the linked harnesses.

```sh
d=research/work-items/RE-005-json-entry-508c300
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
bash research/work-items/RE-005-map-collectors-50548f0/build.sh work/ip27
bash "$d/build.sh" work/ip27 work/aw27
python3 -B "$d/census.py" work/aw27/{u12,u16,b-same,b-repeat} work/ip27/first >work/aw27/replay-entry
diff -u "$d/offline.log" work/aw27/replay-entry
for span in 508c300:508c531 509b450:509b5a8 500c2d0:500c984 50871b0:50873f5 512fb60:512fc85; do
    objdump -d -Mintel --no-show-raw-insn --start-address=0x${span%:*} --stop-address=0x${span#*:} artifacts/node/115/hl-node
done
```

Append --write to regenerate, --register to register via register_census_delta
in dep-vendored-crates-06, then run make catalogue.

Recursive callee operands, helper unwind, final placement, type provenance
and other instances remain open. No gate change. Two superficial collector matches at
0x5014580 and 0x502fc80 have different value writers at 0x57cdcf0 and
0x517fb30 and lead back to risk callers at 0x51cccc0 and 0x517fc80.
They are excluded. Next compare the sibling compact jj writer at
0x51239f0 against a build with a shared tag helper.
