# RE-001 #3906 · Round sets, waiting TWAPs and global votes

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 3dc4885888. Can one compilation distinguish
the waiting map from other same-layout maps and recover two missing
sibling arms of already located readers?

## Evidence

All three extents are complete FDEs in ELF virtual addresses.

| FDE | JSON arm | Raw equal | Outside fields | Fields | LSDA bytes |
|---|---|---|---|---|---|
| 0x27ca2b0..0x27ca666 | round map | 865/950 | 862/862 | 22 | 80 |
| 0x27cdd00..0x27ce071 | waiting map | 805/881 | 801/801 | 20 | 72 |
| 0x27d57d0..0x27d5a3d | vote sequence | 555/621 | 553/553 | 17 | 72 |

At 0x1f4a843 and 0x1f4a902 the reader at 0x1f4a3a0 references
round_to_val and initial_round. It calls 0x2d672f0 at 0x1f4a654
and 0x1f4a8a5. That reader dispatches to the previously established
sequence 0x27e8f70 at 0x2d673e1 and to this map at 0x2d67525.
The map scales by 32 at 0x27ca318, 0x27ca533 and 0x27ca64c. Its
value reader 0x1e2bb70 and constructor 0x2da40b0 agree with the
sequence path in RE-001-node115-round-sets-27e8f70. The inferred
Round and BTreeSet<User> model there gave a 982-byte map sibling.

The FDE [0x27cdd00, 0x27ce071) receives the call at 0x2d7fe05.
The TwapTracker reader 0x1f7ae10 calls 0x2d7fbd0 at 0x1f7b1d6 and
0x1f7bc60. Its references at 0x1f7b826 and 0x1f7bf56 identify the
three-field record and user_to_id_to_waiting. The outer insertion at
0x27cdd65 and both cleanups at 0x27cdf51 and 0x27ce028 scale by 56.
The value call at 0x27cde7d reaches 0x2d93eb0. Its sequence and map
arms at 0x27e3ec0 and 0x279a000 use readers 0x1dd1c10 and 0x1dba5d0.
Both call 0x1f1e190, which references the four-field WaitingTwap label
at 0x1f1e567. offline.log records the sites, displacements and helpers.

The RawSignatureTracker reader at 0x1f48870 references its label at
0x1f4916e. It calls 0x2d83530 twice. Sites 0x2d83621 and 0x2d83765
select this sequence and the map sibling 0x2799d90. The sequence
scales by 272 at 0x27d5830, 0x27d5928 and 0x27d5a07. From 0x27d5857
the pair reader 0x1dc94b0 calls 0x1f38bd0. This reaches 0x27cc670
via 0x2d97000, the UniqueKeyState vote path examined separately in
RE-001-node115-global-vote-map-27cc670. Unit keys and the concrete
VoteGlobalAction, Validator and CValidator types are model choices.

## Model and comparison

The existing MIT kind-json stage supplies the locked map harness.
build.sh substitutes TwapId and WaitingTwap for the two inner types
including the tree iterator use. PerpMarket is a model choice. Both
PerpMarket and SpotMarket reproduce the 536-byte inner sequence and
608-byte inner map outside relocations. This cannot identify the market.
The 16 post-ThinLTO state objects agree between two clean builds.

Three relocation-qualified visitors, zero raw-equal bodies. 2225/2452
bytes agree raw and 2216/2216 agree outside 59 four-byte PC32, PLT32
and GOTPCREL fields, each with addend -4. CFI instructions and 224
LSDA bytes agree. Reader redirects to 0x1dbe580 and 0x1dbd1f0 pass
masking for the round and vote arms and fail destination checks.
One low-bit change at each byte, shifts by one byte and both one-byte
extent changes fail comparison with destination checks. The same compiled
bytes also occur in the 0x278fb60 model. The distinct target bodies at
0x278fb60, 0x27a4270, 0x27a9270 and 0x27aa8a0 and the four individual
value-reader substitutions fail the binding test. The waiting
comparison counts only the distinct target at 0x27cdd00. No additional
source-body credit for the shared bytes, helper credit or sibling credit.

Round key, set reader, iterator and builder measure 175/184, 1064/1304,
671/938 and 691/706 compiled/target bytes. The vote builder is 353/356.
The waiting nested reader is 1741/1739, vector cleanup
308/324, constructor 472/469 and error helper 207/102. The read.rs
paths and line numbers differ (597/570, column 9). The duplicate key
bytes agree. Link layout, personality, deeper calls, data, vtables and
whole-component identity remain open. Next compare the nested reader's
error exits. No gate change.

## Reproduction

Run from the repository root under Linux x86-64 with rustc 1.95.0,
Python 3 with assertions, pyelftools, Capstone and GNU c++filt.
Use fresh output paths. The build uses locked offline release, ThinLTO,
v0 names, import instruction limit 60 and five jobs. Static analysis only.

```sh
p=research/work-items/RE-001-node115-round-twap-vote-27ca2b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
d=$(mktemp -d work/waittwap.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/waiting.py" "$d" >"$d/offline.log"
cmp "$p/offline.log" "$d/offline.log"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used waiting.py with --write. Registration uses the same
census.py command with --register, followed by make catalogue.
