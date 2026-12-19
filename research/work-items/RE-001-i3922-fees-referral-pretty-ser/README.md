# RE-001-i3922-fees-referral-pretty-ser

Two node #115 pretty-JSON struct serializers, found on the evm-rpc-p01 part list (#3922) by
address proximity but owned by **fees**. Both windows are relocation-qualified against a
rustc 1.95.0 ThinLTO rebuild: 2 windows, 1,165 B, 1,033 B raw-equal, 0 differences outside
relocation fields, 33 relocation fields, symbols one-to-one with destinations per build, no LSDA.

| Window | Bytes | Build | Model |
|---|---:|---|---|
| 0x2745bb0..0x2745e0f | 607 | codegen-units=2 | Serialize for a struct with one field required: &Amount |
| 0x2745e10..0x274603e | 558 | codegen-units=3 | Serialize for a struct with code: &String, nReferrals: &usize, referralStates: &Vec<entry> |

## Observations (offline.log)

- Both bodies write through serde_json::Serializer<&mut Vec<u8>, PrettyFormatter> (indent counter and
  has_value flag in the serializer). Field names are .rodata strings at 0x4592a8 (required),
  0x459e80 (code), 0x5f69c1 (nReferrals) and 0x5f69cb (referralStates).
- Each has one caller, 0x273ab80 (owners.tsv: fees, inventory rule). owners.tsv gives both bodies
  lead crate:serde_json only through inlined serde_json panic Locations.
- 0x2745bb0 calls 0x24a5b60 for the value; 0x24a5b60 formats an f64 with 0x44a61d0
  (registered as "Format quoted info amounts at precision ten", RE-012 info amount chain), so the
  field is modelled with that Amount type.
- 0x2745e10 calls a separate serialize_entry for each field: 0x25a0750 (String), 0x2590810 and
  0x259f500. 0x259f500 has this one caller and calls 0x2739570, registered as the fees
  ReferrerStateEntry serializer, so referralStates is a sequence of those entries.
- #115 passes the loaded field reference (not its address) to serialize_entry and loads all fields
  at function entry. The harness reproduces this with hand-written impls that destructure self and
  pass the references directly.

## Inferences and unknowns

- The struct and type names (Required, Referrals, ReferrerStateEntry) are inferred; the real field
  types beyond what the callees show are unknown. The model ReferrerStateEntry is not compared.
- Whether #115 uses hand-written impls or a derive that LLVM argument-promoted is unknown; the
  bytes are equal either way.
- **Two builds.** No single codegen-unit count reproduces both: at codegen-units=2 the Referrals
  body inlines the String entry (698 B), and at 3 the Required body keeps its entry out of line
  (524 B; same at 4, 6, 8 and 16 in scratch sweeps). The node own partition is not reproduced.
  The verify negative results are in offline.log.
- Company structs, Vec<u64>/Vec<u32> users and pin_ser in harness/src/main.rs are build devices.

## Verify

    (cd research/work-items/RE-001-i3922-fees-referral-pretty-ser && sha256sum -c MANIFEST.sha256)
    python3 -B research/work-items/RE-001-i3922-fees-referral-pretty-ser/verify.py --self-test
    python3 -B research/work-items/RE-001-i3922-fees-referral-pretty-ser/verify.py --rebuild --self-test
    python3 tools/run_tests.py --only tests/test_fees_i3922_referral_pretty_ser_115.py

--rebuild runs two cargo builds (about one minute).
