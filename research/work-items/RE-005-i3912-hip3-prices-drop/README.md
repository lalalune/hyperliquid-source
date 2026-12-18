# RE-005 #3912 · Hip3DeployAction cleanup at 0x3b62c50

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference ea08a19031 with the RE-005-i3912-buffered-actions reader packet.
Which map layouts account for its 16 calls to a 2,753-byte drop function?

## Evidence

All addresses are ELF virtual addresses. FDE 0x123bf70 covers
[0x3b62c50, 0x3b63711). Every one of the four JSON variant readers
at 0x3afa1f0, 0x3ae7b80, 0x3b26140 and 0x3b041c0 contains four
E8 calls here. check.py checks the source relocation names from those
readers and all sixteen direct targets. See offline.log for sites.

The byte discriminant loads at 0x3b62c61. Values above 16 branch
to 0x3b62f65. The signed offsets at 0x7ae1d8 select 17 destinations.
Entry 7 is +1059. The path for the optional cap has 40-byte pairs
in the ring and the key region starts at +0xb8 in a tree leaf.
The bare u64 build has 32-byte pairs and keys at +8. The 40-byte
stride independently agrees with the two u64 or null branches in
RE-005-caps-map-5121bf0 and RE-005-map-collectors-50548f0.

The +1034 arm takes the tree path at 0x3b6306a and jumps from
0x3b6306e to 0x3b63148. A second jump at body +854 also goes there.
The shared epilogue ends with a tail jump at 0x3b63159 to 0x3931430.
This identifies a missed sharing opportunity in the earlier rebuild.

## Implementation and comparison

The unmodified RE-010-alt-action-deserializers Cargo build reproduces
the earlier 2,705-byte negative. In a work copy of the Rust payloads,
changing only the SetOpenInterestCaps map payload to Option<u64>
gives 2,769 bytes in the probe. Its separate epilogue at +1054
leaves table entry 7 at +1076. Reusing the oracle Prices type for
SetFundingMultipliers, SetFundingInterestRates and SetFundingClamps
gives 2,753 bytes and restores the shared epilogue. This is evidence
for layout and shared cleanup. Exact wrappers, the null input policy
and acceptance of wire values remain open. No shared type changes.

Two builds produce identical bodies.bin and comparison.json. The one
selected function has 2,527/2,753 bytes equal raw and 2,517/2,517
outside actual four-byte object relocations. No raw-equal claim.
The record stores hashes, raw differences, addends, CIE, CFI,
116 LSDA bytes and individual helper candidates. Unwind compares
equal. One PC32 table, 35 GOTPCREL references to sdallocx and
panic_in_cleanup and 23 PLT32 branches account for the mask.
The replay checks all table entries, both GOT slots and the three
unwind resume branches. No vtable reference identified here.

Of 20 remaining edges, ten have matching bodies outside helper
relocations. Five have different bytes at 0x392d6d0, 0x3905690 or
0x3904070. Five have different lengths at 0x3931430, 0x3b63e90 or
0x390b5b0. No helper credit. Four equal-size FDEs pass the masked
test, but operand +1462 goes to different Hip3StarProxyOperation
drops. The caller edges single out this copy. No credit for
0x21d9490, 0x36dd220 or 0x57aae40. Reversed tables, short bodies
and changed fixed bytes fail. A changed relocation byte survives.

## Independent decoder control

route.py follows two JSON paths from the visitor at 0x3664f90 using
the unshortened object symbols and E8 operands. The optional model
changes deserialize_any at 0x395fd10 from 1,874 to 1,895 bytes and
matches its fixed bytes. At the deeper 0x39891d0, Option<u64> gives
159 bytes. Option<Unvalidated<u64>> gives 333 and matches outside
relocations. This wrapped probe also shares the other map type in
the opposite direction by defining Prices as UnvalidatedMap<Coin,
Decimal>. It preserves the exact compiled drop bytes while restoring
the 932-byte funding pair reader at 0x3b7c4e0 from 1,066 bytes.
This supports a common map type but shows that cleanup alone cannot
prove which one. Both inferences are limited by mismatches in the
sequence visitors at 0x378a830 and 0x37930e0 (183 and 47 fixed
differences). Only a common direct call is followed at each
mismatch. No additional window or transitive match is claimed.

## Proxy control

The wrapped build plus optional CancelAll.assets preserves the drop
body and matches its +1462 callee 0x3b63e90. This checks the hypothesis
of RE-005-node115-wire-low-proxy against buffered decoding. The JSON
reader 0x3b23f10 matches 2,063 fixed bytes and the MessagePack reader
0x3af7480 matches 2,543. Both carry the assets and duplicate-field
literals. Both reach deserialize_option twice, with matching helpers
at 0x398b7f0 and 0x3988120 respectively. These observations support
an optional list. No runtime behavior claim or further credit.
RE-002-node115-deps-wave-requests already registers both readers.

## Reproduce

From repository root, Linux x86-64, rustc and Cargo 1.95.0, Python
3.12.3, pyelftools 0.33. Use fresh output directories or reuse the
two dependency builds from the buffered reader packet. Probe options
are in build.sh. The scripts use offline compilation and static
analysis only. No probe or captured executable runs.

```sh
r=research/work-items/RE-005-i3912-buffered-actions
p=research/work-items/RE-005-i3912-hip3-prices-drop
bash "$r/build.sh" work/proof70 work/proofdep70
bash "$r/build.sh" work/repeat70 work/repeatdep70
bash "$p/build.sh" work/caps70 work/proofdep70 caps
bash "$p/build.sh" work/prices70 work/repeatdep70
bash "$p/build.sh" work/prices70b work/proofdep70
python3 -B "$p/check.py" --build work/prices70 work/caps70 work/repeatdep70
python3 -B "$p/check.py" --build work/prices70b work/caps70 work/proofdep70
bash "$p/build.sh" work/wrapped70 work/proofdep70 wrapped
python3 -B "$p/route.py" work/proof70 work/prices70 work/wrapped70
bash "$p/build.sh" work/proxy70 work/repeatdep70 proxy
python3 -B "$p/proxy.py" work/proxy70
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write with the first comparison to regenerate, then --register
and make catalogue. Transitive helpers, final link placement and
whole-component identity remain open. No gate change. Next isolate the two sequence visitor differences and check the map paths.
