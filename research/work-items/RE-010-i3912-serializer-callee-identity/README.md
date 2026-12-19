# RE-010 #3912: callee identity of the RE-010 serializer record

- Component ID: action-wire. The windows withdrawn here are foundation / vendored-crates; the relabelled ones are action-wire.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source: `research/work-items/RE-010-alt-action-serializers` (record `comparison.json` SHA-256
  `250123f56244dd94c00a882bb4135c7c326d79540308b78932913c22567f2208`, harness unchanged), rustc 1.95.0
- Claim status: observation (call destinations, FDE extents, compiled bodies); the verdicts apply the rule below
- Scope: every PLT32 call operand of the 4,127 records of that `comparison.json`. Not judged: calls whose #115
  destination nothing identifies, callees of callees, records of other packets (listed as leads only).

## Question

Issue #3912 asked that the RE-010 serializer `rebuild.py` check callee identity: the registered windows 0x50ac7d0,
0x50b0260 and 0x467afe0 (`SerializeStruct::serialize_field`, accepted by code alone) call the `Unvalidated<Token>`
Content writer 0x50ba9f0 / 0x469a670 in #115, while their RE-010 source calls `Hip3SubDeployerActionVariant` and
`OrderTypeWire` serializers. `rebuild.search()` checks literals and jump tables, but call operands are only recorded,
and for a library generic the first equal body wins.

## Rule

For each record and each PLT32 call in its source, `census.py` takes the #115 destination of that call and the set of
functions identified there:

1. compiled: short symbols of every function of the 13 RE-010 builds whose body agrees with the #115 FDE at the
   destination (same test as `rebuild.search()`: equal outside relocation fields, no checked literal or jump table
   false; same eligibility limits);
2. registry: 0x50ba9f0 and 0x469a670, which no RE-010 build reproduces, are identified as
   `Unvalidated<T>::serialize` by the registered windows `node115-aw-unvalidated-token-content-*`
   ([RE-005-node115-unvalidated-token-content](../RE-005-node115-unvalidated-token-content/README.md)).

A call is *other* when its destination is identified and the source callee is not among the identifications. A record
with an *other* call is `kept-with-alternative` when some compiled function of the builds agrees with the record's
#115 FDE on the same basis and calls an identified function at every identified destination. Without such a function,
a first-party payload serializer accepted by its own literals is `kept-callee-differs`: it stays registered and its label
says that #115 calls another function at some call sites. That follows the precedent of `reuse_withdrawn()`, which keeps
literal-identified payload copies whose callees differ. Any other record is `withdrawn`, and `rebuild.register()` leaves it
out (`callee_identity()`), as rule h requires.

## Results (`offline.log`, `table.json`)

| Records of `comparison.json` | Count |
| --- | ---: |
| every identified callee is the source callee | 2,314 |
| no call goes to an identified destination (not judged) | 1,534 |
| an identified callee differs; another build gives a consistent function (`kept-with-alternative`) | 160 |
| an identified callee differs; payload named by its literals (`kept-callee-differs`) | 17 |
| an identified callee differs; nothing else identifies it (`withdrawn`) | 102 |
| all | 4,127 |

279 records, 343 call sites, 4,685 identified destinations (4,683 compiled, 2 registry). Every one of the 279 has a
registered window: 152 from RE-010-alt-action-serializers, 127 from other packets.

- Issue #3912 windows: 0x50ac7d0, 0x50b0260 and 0x467afe0 are `kept-with-alternative`, and so is 0x467b590 (268 B,
  body equal to 0x50ac7d0). The `units-3-separate-unit` build gives a `SerializeStruct::serialize_field` with the same
  body (`same_body: true`) that calls `Unvalidated<T>::serialize`, the function #115 calls. Their windows stay. The
  `refers` entry of these records in `comparison.json` names the wrong callee, and `table.json` holds the correction.
  The other 156 kept rows are the same case: the same compiled body comes from an instance of another type. All 160
  alternatives have `same_body: true`.
- Withdrawn from `research/byte-windows/fp-action-wire.json`: the 52 RE-010 windows with verdict `withdrawn`
  (10,036 B), all neutral foundation / vendored-crates library generics:
  - 47 rmp `TaggedSerializer::serialize_newtype_variant` (143/153 B), for example 0x2278d00, whose source calls
    `SettleQuestion2::serialize` while #115 calls 0x28df030, identified as `TokenChange::serialize`.
  - 4 `SerializeStruct::serialize_field`: 0x25c8300, 0x25ca890, 0x50b22c0 and 0x50b2620. Their source calls
    `OrderBuilderInfo`, and #115 calls 0x25d4fb0 / 0x50bacf0, which the builds identify only as `Unvalidated<T>::serialize`.
  - 1 `SerializeMap::serialize_entry`, 0x41b2190: `VaultChange` against `Hip3CrossMarginTradingMode`.
- Relabelled, not withdrawn: the 7 RE-010 action-wire payload windows with verdict `kept-callee-differs` (6,734 B).
  - `RegisterAssetRequest` 0x28db770 and 0x28db9d0, `RegisterAssetRequest2` 0x28dd000 and
    `UnvalidatedReferenceOracleConfigChange` 0x28e1150: the source calls a `SerializeStruct::serialize_field`, and #115
    calls a function identified only as `SerializeStructVariant::serialize_field`.
  - `Hip3StarProxyOperation` 0x36a5d40 and 0x36a6440: two field writers have another body.
  - `UpdateIsolatedMarginAction` 0x3c232a0: the source calls serde_json `Formatter::write_i64`, and #115 calls 0x4671060,
    identified as `serialize_i64`.

  Their label now ends with "#115 calls another function than this source at some call sites
  (RE-010-i3912-serializer-callee-identity)". RE-005-i3912-action-compiler-windows still requires 0x3c232a0.
- No window is added. No acceptance gate changes. `apply_registry.py` changed the shard. A full `rebuild.py --write`
  gives the same result for these windows, but it would also re-add RE-010 windows that other changes had
  removed (28 at 89de7d70ed), so it was not run.

Leads, not changed here: 50 of the 127 rows registered by other packets have verdict `withdrawn` (19,002 B).
48 of them come from RE-002-node115-json-map-entry-payloads-link, 1 from RE-002-node115-rmp-serde-json-monomorph-census
and 1 from RE-002-i3929-vendor-peer-relocations. 10 more are `kept-callee-differs`, all from
RE-010-i3912-action-wire-relocations-wave1. Those packets carry their own evidence. These rows only show that the RE-010
source of those bodies calls another type.

## Limits

- Callee identity is checked one level deep. A destination counts as identified only when a compiled function agrees
  with it, so a call to a function nobody reproduces is not judged (1,534 records have only such calls).
- Short symbols drop the hash and the generic arguments of library functions. Two instances of one generic with
  different type arguments therefore count as the same callee, so the check is lenient there.
- The 13 builds depend on the checkout path (see the RE-010 README). The census uses the fixed path of
  `rebuild.build_all()`.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-serializer-callee-identity
python3 $P/census.py --build work/callee-identity   # new directory: compiles the 13 RE-010 layouts (~8 min, 16 cores)
python3 $P/apply_registry.py                         # idempotent: withdraw / relabel only the windows table.json names
python3 $P/verify.py                                 # no compiler: rechecks table.json, registry and 3 controls
python3 tests/test_alt_action_serializers_115.py
```

Two census runs from separate clean builds wrote the same `table.json` (digests in `offline.log`). `verify.py`
re-derives each listed call site from `comparison.json` and #115: the PLT32 field and source symbol, the destination
address, and the destination's FDE size and SHA-256. It also checks that the registry identifications exist and that
no withdrawn record is registered from RE-010. It must reject three controls: a source callee swapped to the
identified one, a destination moved by 16 bytes, and a withdrawn window put back.

## Next question

Do the 50 withdrawn-verdict windows that other packets registered (48 from RE-002-node115-json-map-entry-payloads-link)
have callee evidence of their own? If not, they should be withdrawn under the same rule.
