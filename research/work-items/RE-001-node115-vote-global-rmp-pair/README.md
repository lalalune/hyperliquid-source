# RE-001 #3929 · Two VoteGlobalAction MessagePack serializers

Linux AMD64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c50d036fe3. Action-wire. The two empty S3 rows are missing
from the eight VoteGlobalAction results of the
[prior action rebuild](../RE-010-alt-action-serializers/README.md).
All coordinates are ELF virtual addresses.

## Evidence

| Whole .text FDE | Direct call sites | Table | Writer model | Raw | Helper calls matching by body |
| --- | --- | --- | --- | --- | --- |
| 0x28e7450..0x28e9911 | 0x225f0a8, 0x28a4e41 | 0x5fc5c4 | BufWriter | 7772 | 41/130 |
| 0x28e9920..0x28ebde1 | 0x228b203, 0x28a02f7 | 0x5fc78c | Vec | 7769 | 122/130 |

The second caller in each row is inside a UniqueKeyState serializer.
See the [consensus parent packet](../RE-008-node115-consensus-identity-batch-31/README.md).
The replay checks all four call boundaries from their caller FDE starts.
At 0x28e745e the first implementation loads the initial word. It subtracts
20 and uses table index 77 on unsigned underflow. The second performs the
same operation at +14. Each jump table has 114 distinct destinations.
The compiler's table relocations predict all signed relative offsets.
Each body has 280 matching literal references including VoteGlobalAction,
the short variant names and field names. No signing or target execution.

## Implementation and comparison

The probe reuses the repository's MIT Rust action types, applies
`layout.patch` to a temporary copy of vote_global.rs, and compiles two
rmp-serde 1.3.0 struct-map specializations. The changes model serializers
and type distinctions. They do not recover nominal field types or imply
that the wrappers have the same behavior under another serializer.

* User forwards to H160. Broadcaster has a separate out-of-line
  hexadecimal writer. The target calls 0x23caa50 at 0x28e7b74 but
  0x24a57d0 at 0x28e8e97 and 0x28e9004.
* The gg.s and tt.r fields share one wrapper. The two paths meet at
  0x28e91f4 and call 0x21f68b0. The uu.m path instead calls 0x21f5b60
  at 0x28e950b. A distinct wrapper prevents LLVM from merging their
  tails. Names Amount and Limit are arbitrary. During exploration the
  two H160 aliases gave 9281 bytes. Keeping Broadcaster separate and
  specializing gg.s and tt.r gave 9375. Separating uu.m gave 9409.

Two distinct symbols in each of two builds have identical unplaced
instruction bytes. This is one 9409-byte sequence and two disjoint
target windows. Each matches all 7765 non-relocation bytes, with
281 PC32 fields for data and 130 PLT32 fields for calls. Every field
is four bytes with addend -4. Zero raw-equal windows. No placement.
The CFI programs match after ignoring trailing zero padding and FDE
header pointers. There are no LSDA pointers. The replay rejects
truncation, flipped opcodes and individual redirects against recorded
destinations. The target digest and exact replay bind the comparison.

Each assignment uses 76 source helper symbols and 67 target destinations.
Each source symbol consistently selects one destination. The replay
compares complete helper bodies outside their own object fields to
distinguish writers. Swapping writers gives only 3/130 matching calls
in each case. The compact records keep the source and target hashes,
extents, per-symbol sites and failures. Only 34/76 and 70/76 respective
helper symbols match by this test. These counts do not validate nested
relocations. Several compiled helpers share one target. None receives
credit here. The file type inside BufWriter and the original build
profile are probe choices.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU patch,
rustc and cargo 1.95.0. Run from the repository root. The replay uses
the locked RE-010 harness dependencies offline, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
and RUSTFLAGS="-C save-temps". See build.sh for exact rustc options
including the two LLVM thresholds set to 225. No final link or execution
of either probe. Initial capture used --record then --register and
`make catalogue`.

```sh
set -e
p=research/work-items/RE-001-node115-vote-global-rmp-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/vote-rmp.log
diff -u "$p/offline.log" work/vote-rmp.log
objdump -d -Mintel --start-address=0x28e7450 --stop-address=0x28e9911 artifacts/node/115/hl-node
```

No acceptance gate changes. The concrete helper graph, CIEs, placement
and integrated behavior remain open. Next compare the BufWriter
struct-variant helper at 0x2278880 across import settings.
