# RE-005 #3912 · Link the four high SpotDeployAction writers

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 5db0e5d1a6. Static comparison in original ELF virtual addresses.

## Evidence

Can the four writer bodies be linked from independent Rust objects,
other caller instructions and read-only data? [Raw results](comparison.json)
record the predictions and every raw difference before and after placement.
Each witness tuple gives its FDE start, displacement offset, destination,
Rust symbol without the compiler suffix and unlinked body SHA-256.

| Full .text FDE, exclusive end | Writer | Raw before | Raw after | New fields |
| --- | --- | ---: | ---: | ---: |
| 0x53855a0..0x5386fe9 | Compact JSON | 5966 | 6729 | 200 |
| 0x5386ff0..0x5388943 | MessagePack, distinct string calls | 5820 | 6483 | 170 |
| 0x5388950..0x538a2a3 | MessagePack, shared string calls | 5819 | 6483 | 170 |
| 0x538a2b0..0x538bcf9 | Pretty JSON | 5965 | 6729 | 200 |

All four windows retain the original compiler comparisons and registrations.
23,570 of 26,424 bytes agree before placement. The [prediction](placed.bin)
agrees on all 26,424 bytes using other parts of the target ELF. This
diagnostic adds no raw-equal credit and no new windows.
The 740 placements comprise 264 PC32, 354 PLT32 and 122 GOTPCREL. Every
field is four bytes with addend -4. There are no instruction rewrites.

## Method and controls

[link.py](link.py) keeps the assignments and FDE starts from the
[JSON](../RE-005-i3912-spot-deploy-json/) and
[MessagePack](../RE-005-i3912-spot-deploy-rmp/) packets. The prior analysis
had already seen the addresses. This is a reproducible independent derivation
of operands under those assignments. Before predicting, fill all four FDEs
with 00 and remove them from the search. Repeat with FF. Both predictions
must agree before comparing any proposed displacement with its measured bytes.

* A unique aligned table in .rodata resolves all 16 object offsets per
  writer. Disjoint FDEs 0x3b57270 and 0x3b58cc0/0x3b5a630 match the fixed
  bytes, literals and tables. They identify the shared constants below
  0x500000. For pool-local strings search after the new table for the first
  instance with five matching neighboring bytes on either side, within 64 KiB.
  This distinguishes token from the prefix of tokens. No witness earns credit.
* Follow dispatcher sibling calls to Hip3DeployAction and UserOutcomeAction
  in the [arm table](../RE-005-i3912-action-enum-calls/operands.tsv).
  Compare their complete FDEs, literals and tables with Rust serializers
  sharing the same full serialize_struct_variant symbol in that build.
  Require a single destination per shared symbol and relocation kind.
  For example the two MessagePack families lead to 0x51180b0 vs 0x51183e0.
* Other payload witnesses in [0x5170000,0x53e0000) supply the Token call
  at 0x50ba9f0. CValidatorAction supplies drop glue and a repeated field call. Sibling drop calls disagree between compilation regions. Selecting
  witnesses in the same 1 MiB block as the writer gives 0x53d9ac0 for
  JSON and 0x53d9ea0 for MessagePack via 0x5383800 and 0x5382a50.
  This locality rule is an inference tested here, not a general linker rule.
* The initial 692 placements left 48 PLT32 calls open. Three otherwise
  identical 287-byte helpers (303 in MessagePack) have the same outgoing
  destinations. Matching CValidatorAction with the same Rust variant and
  field symbols gives a unique call to 0x50adeb0 or 0x50b0ee0. This
  resolves three sites per writer.
* For eight more calls per writer use the same displacement offsets in the
  middle-band witnesses. Decode their callees and find same-size FDEs in
  [0x5000000,0x51b0000) with identical instructions except for four-byte
  RIP-relative displacements and external direct call/jump displacements.
  Require complete decoding. When multiple candidates remain, compare
  their ordered FDE destinations one level deeper by that same rule.
  For example the ten 410-byte shapes split by their collection routines,
  including 1663 bytes at 0x4fe8f40 and 1530 at 0x4fe4ac0. This is only
  a search for link destinations. No helper bytes enter the Rust text.
* For registerToken, the JSON object helper matches 12 compact or 13
  pretty candidates in that interval. Only 0x5127400 and 0x511f7e0
  respectively reach a payload with name, szDecimals and weiDecimals.
  For MessagePack scan 200..1024-byte FDEs for a fixmap-two store in
  the first 96 bytes. Of 93 candidates with two FDE references, follow
  the second to the entry helper in [0x5200000,0x5400000). Require four
  ordered FDE references with two string paths and two TokenSpec paths.
  Identify keys by literal references or immediate chunks including
  weiDecim and mals. Different string and payload pairs select 0x51267b0
  through 0x530dfa0 (0x5a297f0 and 0x5a29520). Repeated pairs select
  0x5127ef0 through 0x530daa0 (twice 0x5a29520). These routing tests
  make no claim of Rust equality for these descendants.
* Apply each proposed S - 4 - P to its original zero field. Shifting any
  destination by eight fails. A first-opcode flip fails the raw comparison. Clearing all relocation fields restores the parent objects exactly.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7, GNU patch, rustc and Cargo
1.95.0. Use two fresh output directories under work/. The parent build
function uses the existing locked offline harness, release ThinLTO, two
codegen units, save-temps and at most five jobs. Only objects are read.
The [offline log](offline.log) reproduced across both build trees.

```sh
P=research/work-items/RE-005-i3912-spot-deploy-link
python3 "$P/link.py" work/spot-links-a --build
python3 "$P/link.py" work/spot-links-b --build
python3 "$P/link.py" work/spot-links-b | diff -u "$P/offline.log" -
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Catalogue blocker

At 19662ac30a, make catalogue stopped on the stale central index digest
of RE-007-i3916-risk-tier-by-leverage/records.json. The earlier manifest
failure for margin_tiers.rs was fixed upstream by bb18b2a301. The index
still pinned the archived records-before-integration.json. The two records
differ only in the Rust symbol hash suffix. The previous object, target,
relocations and CFI are unchanged. These checks reproduced the current record
and two matching builds before refreshing only that digest in the shared
index via byte_windows_io.replace_windows. No risk shard or packet edits.

```sh
d=research/work-items/RE-007-i3916-risk-tier-by-leverage
sha256sum -c "$d/MANIFEST.sha256"
CARGO_BUILD_JOBS=4 python3 "$d/verify.py"
diff -u "$d/records-before-integration.json" "$d/records.json"
```

## Remaining gaps

Matching a destination does not prove callee identity. Earlier child size
mismatches, vtables, GOT contents, final ELF layout and the component
denominator remain open. CFI and LSDA comparisons stay in the parent
packets. No new extents or gate changes. Next compare the 494-byte
MessagePack newtype helper with the 484-byte Rust body, including how
the two reserve paths affect its error handling.
