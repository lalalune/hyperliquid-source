# RE-005 #3912 · Four buffered map readers under VoteGlobalAction

Action-wire dependency vendored-crates, Linux x86-64 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6cd3e447ba. Which buffered ContentDeserializer::deserialize_any
instances are reached through the VoteGlobalAction newtype readers?

## Evidence

Original ELF VAs. Each row gives the first checked E8 site in the
registered VoteGlobalAction decoder at 0x4689590, the final newtype
reader, and one complete serde FDE. Each newtype reader has three
calls to the indicated body at +67, +161 and +236. check.py checks
all intermediate calls too, including the longer route through
0x3973940 and 0x468c320. No extra caller credit.

| Vote site | Newtype | FDE and start | Compiled map | Raw | Fixed |
|---|---|---|---|---:|---:|
| 0x468a59d | 0x3a9f4e0 | 0x122a8d4, 0x3953c80 | Address, bool | 1238/1403 | 1227/1227 |
| 0x46898e2 | 0x3a9e7e0 | 0x122ab20, 0x3956860 | Index, bool | 1230/1396 | 1220/1220 |
| 0x4689d53 | 0x3a9be40 | 0x122aee8, 0x395bbd0 | Address, u64 | 1230/1396 | 1220/1220 |
| 0x4689efb | 0x3aa3ca0 | 0x122b14c, 0x395e460 | Hash, bool | 1239/1405 | 1229/1229 |

The four compiled bodies have different hashes, including both 1396-byte
instances. The types in the table are source witnesses from the L1Map
drop symbols. The concrete Rust types of the node remain inferred.
The 22-entry dispatch tables at 0x7a3a8c, 0x7a3d4c, 0x7a41a8 and
0x7a4410 agree in full. Each reader uses the ExpectedInSeq vtable
at 0x6473b80, with method 0x5c4ef80, and the overflow location at
0x6473b68, serde/src/private/de.rs line 1532 column 21. These are
checked against the object including the path bytes. Remapping only
the final consumer left an 82-byte path here. Remapping serde during
the Cargo build reproduces the 61-byte path in #115.

## Implementation and comparison

The sibling RE-005-i3912-rmp-action-input input.rs instantiates the
decoder. The new builds use an LLVM ThinLTO import limit of 60, 16
units, overflow checks, opt-level 3 and locked offline dependencies.
Each body has 44 four-byte relocations with addend -4. Three PC32 fields
reference the table and data above. The remaining 35 PLT32 and six
GOTPCREL fields are individually recorded. Per instance 34 helper sites
agree outside relocations, four differ in extent and three lack a direct
comparison. visit_seq and visit_map both differ in size in each build.
The 116-byte LSDAs and CFI agree. The replay rejects a reversed table,
shortened body and fixed-byte changes. The helper gaps preclude a
transitive claim. No first-party bytes or gates are requested.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3, pyelftools 0.33.
From repository root use fresh work directories. full.sh compiles the
library and locked dependencies of the outlined reader packet, then
build.sh compiles the consumer. No captured binary runs. Both builds
reproduce the same comparison and bytes. Add --write to the first
object check to regenerate. offline.log contains the compact results.

```sh
p=research/work-items/RE-005-i3912-vote-map-content
bash "$p/full.sh" work/mm25a
bash "$p/full.sh" work/mm25b
python3 -B "$p/check.py" --build work/mm25a/input
python3 -B "$p/check.py" --build work/mm25b/input
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Registration uses check.py --register and make catalogue. Next check
the visitor lengths at 0x3781e50 and 0x374f5b0 against the layout of
the map row vector.
