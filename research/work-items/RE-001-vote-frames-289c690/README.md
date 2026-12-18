# RE-001 #3914 · Vote serializer calls and unwind from 0x289c690

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 9037a213cd. Component l1-shared per the current
fp-l1-shared shard. This follows the earlier [68 serializer
objects](../RE-008-node115-consensus-identity-batch-31/) through
the linker. Can the callers agree on which concrete functions they
call when several compiled functions have identical non-relocation bytes?

## Evidence

Addresses are ELF VAs. The entire prior set comprises 37 ValueState,
29 UniqueKeyState and two tracker serializers. The independent Rust
probe, Cargo.lock and vendored sources are unchanged. Both fresh
ThinLTO links agree on the following measurements.

| Scope | Result |
| --- | --- |
| Target FDEs | 68 distinct starts, 54,196 bytes |
| Selected source STT_FUNCs with exact FDEs | 21 distinct starts, 16,252 bytes |
| Equal positions before masking | 51,883 of 54,196 linked, 51,785 in the prior objects |
| Equal outside fields | 51,528 of 51,528 |
| CIE and CFA program | 68 equal, no LSDA |
| References | 545 PLT32 calls, 10 GOTPCREL calls, 112 PC32 data loads |

[records.json](records.json) holds each compiled body once, both
raw frames and all competing call maps. Each operand row gives the
field offset, ELF relocation type, addend, node destination, link
destination and ELF symbol value. Each field occupies four bytes.
For indirect calls the two destinations are slots. Disassembly and
.rela.text must agree on all positions. The frame comparison retains
the CIE, checks the decoded range, omits the FDE length, CIE distance
and PC, and permits trailing DW_CFA_nop zeros. All 23 data addresses
resolve to the same strings on both sides, including QuorumStatus
and the two one-byte variant names Q and N. The ten indirect calls
use 0x64e4d08, relocated to 0x2eabb50, opposite base_l1map::to_hex_raw.

## Interpretation

A body comparison alone leaves two possibilities at 36 starts. Require
each target callee to correspond to one linked callee across this set.
Allow several target callees to use the same source specialization.
Intersect the possibilities at shared calls until stable. Nine starts
still have two choices. For example 0x289c9f0 calls 0x25e7670, also
reached by 0x28a0b10. Only the latter has a single local match, so
its call selects 0x47870, excluding the 0x47730 alternative for the former.

The [independent rmp placements](../RE-002-node115-rmp-encode-link/)
use the same symbol and pre-placement body hash for the map writers
0x25e7670 and 0x3d4f6d0 and likewise for array writers 0x25e7940 and
0x3d50270. Each pair agrees over 685 bytes outside seven calls in
713 bytes. The replay checks the placed bytes too. Treating each
pair as one source writer selects one candidate for all nine remaining
starts, including 0x3684750 and 0x3686540. Forcing each of the 36
discarded alternatives in turn produces an inconsistent call map.
Uniqueness is conditional on those assumptions and this probe's
candidate set. It establishes neither nominal types nor the original
crate graph.

## Helper limits

The 104 distinct target callees map to 33 linked functions. Four
agree outside the linked relocation fields, three reserve copies
0x231e050, 0x43bd910, 0x5963a10 and 0x5304a50. Four have equal
extents but differ elsewhere. In 0x57ce100 and 0x57ceba0 the three
differences are at +0x15, +0x17 and +0x18. The node uses setb and xor
where the probe uses setae and or for the marker. Collectors
0x52cba80 and 0x52d7380 also differ. The other 96 pairs have unequal
extents. Eleven writer destinations have separately verified rmp
placements. They cannot turn this probe's mismatches into matches.
Helper records retain lengths, body hashes and aligned comparison
details. Deeper helper edges, vtables and whole-link identity are open.
No additional byte credit or gate change. Next isolate the 1,316-byte
collectors and compare the iterator and error paths.

## Replay

Run at repository root with rustc and cargo 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and GNU binutils 2.42. build.sh pins
five jobs, release, offline, locked, x86_64-unknown-linux-gnu,
save-temps and --emit-relocs. The manifest selects opt-level 3,
checked overflow, 16 codegen units and ThinLTO. No captured or
rebuilt executable runs.

```sh
D=research/work-items/RE-001-vote-frames-289c690
(cd "$D" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$D/build.sh")
python3 -B "$D/verify.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
python3 -B -m unittest tests.test_consensus_identity_batch31_115
bin="$tmp/first/x86_64-unknown-linux-gnu/release/consensus_rmp_batch31"
readelf -Wwf "$bin"
readelf -Wr "$bin"
objdump -d -Mintel --start-address=0x289c9f0 --stop-address=0x289cc8f artifacts/node/115/hl-node
```

[offline.log](offline.log) gives the per-link controls. These include
each mask omission, redirects on both sides, short and long extents,
code, CIE, FDE instruction and literal changes. Use --write on the
verify command to regenerate records.json. No registry changes.
