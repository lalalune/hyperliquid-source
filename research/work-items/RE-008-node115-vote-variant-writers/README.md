# RE-008 · Which MessagePack writer feeds the global vote state?

Consensus #3926, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1dbda9dbdd, reconciled with c80cb17e9c. Static only. All
addresses are ELF VAs. Of 17 compared rmp-serde 1.3.0 windows, **10
add 5,031 bytes** under vendored dependencies for consensus. The seven
308-byte windows were registered by the hourly copy scan while this
packet was in review. They keep their existing entries. The
`already_covered` records identify their payload callees through
direct builds instead of relying on the copy's source function.
No first-party byte credit or gate change.

## Evidence

The state writer at 0x5369f10 calls 0x53b2db0 at 0x536a031.
The [prior comparison](../RE-008-i3926-global-vote-53b2db0/README.md)
called this the buffered copy. That description was provisional. Pinning
`rmp_serde::to_vec_named` instead reproduces the entire 9,445-byte parent
outside its 414 fields and **64 of its 75 direct callee symbols** in
the same build, up from 23 with the buffered model. The fallible vector
is a better fit for this call path. This does not identify every caller's
writer type or establish the original source spelling.

The new comparison follows the actual parent object relocations. It
checks the target parent against the earlier packet, including the
114 table entries, 283 literal references and 130 call sites. Each
selected call follows the VoteGlobalAction literal and the given tag.
The compiled callee is selected by its full symbol at that site, including
when another instantiation has identical code.

| Tag | Call | Start | Bytes | Payload helper or data |
| --- | --- | --- | ---: | --- |
| s | 0x53b3fea | 0x52fee50 | 506 | 0x52dcc80 |
| mmm | 0x53b2f31 | 0x52ff5a0 | 308 | 0x53a6bc0 |
| nnn, Q | 0x53b353e, 0x53b405a | 0x52ffcb0 | 577 | 0x57d00b0 |
| PP | 0x53b4522 | 0x5300390 | 308 | 0x53c3030 |
| iii | 0x53b32b1 | 0x53005a0 | 506 | 0x529dbc0 |
| g | 0x53b42e1 | 0x53008e0 | 308 | 0x5360380 |
| xx | 0x53b346c | 0x5300ce0 | 492 | 0x52ad1e0 |
| r | 0x53b38a7 | 0x53012e0 | 512 | 0x52db1e0 |
| fff | 0x53b5267 | 0x5301970 | 308 | 0x53af3d0 |
| JJ | 0x53b3b06 | 0x5302880 | 399 | reduceOnly, disabled, enabled |
| u | 0x53b4634 | 0x5302b50 | 506 | 0x52cd190 |
| YY | 0x53b4022 | 0x5302e20 | 498 | 0x50cbfe0 |
| BB | 0x53b3627 | 0x53031c0 | 308 | 0x53a45d0 |
| kkk | 0x53b4d1c | 0x5303f40 | 308 | 0x53a6bc0 |
| DD | 0x53b30e3 | 0x5304310 | 308 | 0x53aafb0 |
| ggg | 0x53b4f06 | 0x5304ef0 | 506 | 0x52a65d0 |
| qqq | 0x53b2e40 | 0x5305230 | 529 | 0x53af740 |

For example, 0x52fee96 writes marker 0x81. The tag goes through
0x57cf860 at 0x52feea4. After success the branch at 0x52feebd selects
the ring or tree iterator. The ring multiplies indices by 21 at
0x52fef2e..0x52fef4f. The call at 0x52fef8e passes the iterator to
0x52dcc80. The slow path calls 0x5963650, produces the error word
0x2600000003 on failure, and can reach 0x5963a10 for a second reserve.
This fits FallibleWriter's try_reserve followed by extend_from_slice.

## Implementation and controls

[main.rs](main.rs) retains the six map specializations as well as the
vote serializer. [build.sh](build.sh) stages the locked RE-010 harness,
the MIT action model and the prior vote patch under work/. The probe
inlines the map's Serialize method and uses a distinct u64 newtype
for Q. The Units name is a layout stand-in. With ordinary inline and
plain u64 the six map variants each compile to 308 bytes and Q to 574.
Forcing only map inlining gives 63/75 parent callee matches and leaves
Q at 574. Giving Q exactly the same Quantity type as nnn shortens the
parent to 9,436. Distinct wrappers reproduce both 577-byte objects and
their identical relocations while preserving the parent's two calls.
Only one target extent is counted at 0x52ffcb0.

Two builds give nine distinct unlinked bodies (4,327 bytes) across
17 complete STT_FUNC and FDE pairs. [census.json](census.json) retains
exclusive ends, hashes, call bytes, raw differences, CIE and CFI,
and all field destinations. [offline.log](offline.log) gives extent,
raw equal and fixed bytes followed by both hashes. **6,940/7,187 raw
bytes and 6,871/6,871 outside fields agree.** No raw-equal body.
Only 76 PLT32 and three PC32 four-byte fields with addend −4 are
normalized. Replacing each zero placeholder with destination minus
field VA minus four recovers all 7,187 bytes. Destinations are recorded
from #115, so this is conditional placement. Every placed byte is
flipped individually and every truncated body rejected. CIE bytes
agree, FDE range and instructions agree after excluding record length,
CIE and PC references and trailing zero padding. No selected FDE has
an LSDA. These direct writers need no vtable binding.

## Reproduce

From the root with fresh work paths, Linux x86-64, rustc 1.95.0
59807616e, LLVM 22.1.2, Cargo 1.95.0, Python 3.12.3 and pyelftools
0.33. The parent reader imports Capstone 5.0.7. Release O3, 16 CGUs,
ThinLTO, overflow checks, locked vendored dependencies and empty
Cargo homes. Neither the compiled probes nor the capture run.

```sh
p=research/work-items/RE-008-node115-vote-variant-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for k in a b control; do
  bash "$p/build.sh" "work/vote84-$k" "$k" >"work/vote84-$k.log" 2>&1
done
python3 "$p/census.py" work/vote84-{a,b,control} >work/vote84.log
cmp work/vote84.log "$p/offline.log"
```

Recording used the same command with --record, then --register via
RE-008-alt-state-decoders' shard registrar and make catalogue.

## Limits

48 of 76 outgoing calls reach helpers that also qualify in this build.
The remaining 28 have unequal lengths across nine destinations, including
write_str, write_uint, the six collect_seq instances and the YY writer.
No transitive helper credit. The three JJ strings agree by content.
The original types, other paths through the state machine, remaining
11 parent symbols, linker folding and whole-component identity stay open.
Next compare the (Index, bool) and (Text, Option<Text>) iterators at
0x52ad1e0 and
0x52a65d0, both 19 bytes longer in the probe.
