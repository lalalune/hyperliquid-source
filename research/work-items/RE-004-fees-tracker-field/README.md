# RE-004 #3913 · The FeeTracker field in MessagePack exchange state

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component fees. Static analysis, reference tree c1a84046ff.
One first-party writer. No credit for helpers, callers or twins.

## What does the ftr field contain?

The [ownership inventory](../RE-004-node115-fees-owner-inventory/) and
[exchange layout](../RE-009-state-encoder-layout-115/) identify the field.
The direct E8 scan found calls at 0x5480b7a in 0x5480950 and at 0x5481b2a
in 0x5481900. Both enter the same 1,466 bytes at [0x56795d0, 0x5679b8a).
FDE 0xf8dcec and the compiler's function symbol give the same extent.
The [comparison](census.json) retains the CIE and both FDEs. The CIE,
range and CFI agree exactly after accounting for the FDE's CIE backlink
and initial PC. No LSDA or indirect call occurs in this body.

The initial branch tests byte +11 of the serializer. In named mode
the key at 0x929373 is ftr. Both length writes pass 10. The schedule
writer is inline with length 8 and its tiers with length 2. At
0x56796f2 and 0x56796fb two 16-byte loads take the rates at +0x68 and
+0x78. At 0x567971c the tuple writer sees the name FeeRateMapSerde.
The [rate comparison](../RE-004-fees-rate-tuple/) checks that call
separately. The signed and unsigned amount fields load +0x178 and +0x180.
Their helpers call write_sint and write_uint respectively. This is
evidence about the encoded types, without inferring economic units.

The ten fields appear in this order. Offsets are from the tracker base.

| Field | Offset |
| --- | --- |
| fee_schedule | 0 |
| unrewarded_users | 0x158 |
| user_states | 0xb0 |
| referrer_states | 0xf8 |
| code_to_referrer | 0x118 |
| referral_bucket_millis | 0x170 |
| total_fees_collected | 0x178 |
| total_spot_fees_collected | 0x180 |
| collected_builder_fees | 0x138 |
| trials_disabled | 0x188 |

There are no default-value guards around the last four field calls.
The [Rust probe](field.rs) reuses the MIT [trading encoder library](../RE-002-node115-trading-state-encoders/)
for collection and value types. Its own schedule and tracker keep all
fields, pass user states by reference, collect map pairs through separate
methods and serialize a four-rate tuple. The probe models one field in
an existing compound. The compiler context includes a second address
newtype and unrelated scalar field uses. The latter vary the signed and
unsigned amount key lengths while holding the timestamp key length
constant. This retains the observed call argument specialization.
These auxiliary keys are experimental inputs. They make no claim about
other node records or the original compilation graph. Reducing the six
sets of amount and timestamp uses to four changes the writer extent to
1,595 bytes. No compiler outputs are patched to induce agreement.

## Comparison and controls

Two rustc 1.95.0 builds with four codegen units, optimization, overflow
checks, ThinLTO and inline threshold 100 give identical [object bytes](bodies.bin).
The [log](offline.log) reports 1,257 raw bytes equal. All 337 target
instructions decode. The verifier uses only ELF object fields. Twenty
PC32 references select exact byte strings, including two newtype names.
Thirty-seven PLT32 calls map the compiler symbols to 19 observed callee
starts. The address map came from target inspection. For each zero
placeholder the verifier writes S + A - P with A = -4, then compares
all 1,466 bytes. There are no other masks. The indexed-start scan with
room before the next start finds only this FDE equal outside fields.
This search does not cover unindexed code or establish global uniqueness.

Seven same-build callees agree on all 1,461 bytes after placing their
23 references. They cover Address, the schedule's two remaining field
keys, the bucket duration, both totals and collected builder fees.
The two Address GOT calls go through 0x64e4d08 to 0x2eabb50. The
other twelve helper extents differ. The log preserves their sizes.
Their placement in the parent establishes the call sites only. Recursive
callee and data identity, the internals of collection elements, indirect
and tail callers, original build settings, the full component denominator
and whole ELF identity remain open.

The replay rejects 57 displaced bindings, 11,728 individual bit changes,
two shifted starts and 26 corruptions of literals, GOT resolution or CFI.
Three tests check offsets, compact tuple order including negative zero,
and the named representation with defaults and both boolean states.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5, GNU nm and rustc 1.95.0.
The [build script](build.sh) uses the existing locked offline harness.
Only the independent Rust tests execute.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-tracker-field
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate the comparison with `python3 "$p/census.py" --write`.
