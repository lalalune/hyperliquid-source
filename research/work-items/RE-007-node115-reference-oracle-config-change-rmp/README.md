RE-007-node115-reference-oracle-config-change-rmp
=================================================

Issue 3920. Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only; the node was not executed.

Three serde record writers match outside their relocation fields (verify.py, offline.log): two monomorphs of the
config-change record and the writer of the record that holds them. All three were unregistered; 0x4d73bb0 and
0x4d737d0 were on the dex-registry-p02 part list, 0x4d74060 on foundation-p08.

| FDE | writer | bytes | raw-equal | relocation bytes |
| --- | --- | --- | --- | --- |
| 0x4d74060..0x4d744fe | rmp_serde Serializer over an owned Vec | 1182 | 1119 | 80 |
| 0x4d73bb0..0x4d74057 | rmp_serde::to_vec, private FallibleWriter | 1191 | 1104 | 104 |
| 0x4d737d0..0x4d73ba9 | holder record { d, kto }, FallibleWriter | 985 | 894 | 108 |

Raw-equal and relocation bytes overlap where a relocated field happens to hold the same bytes.

Record
------
Keys m, n, r, k, c (one-letter .rodata literals, compared by verify.py). The target code shows:
- n at +0 and r at +0x10 are options with a word tag (cmp dword [x], 1); None writes nil (0xc0). r is written inline
  as a MessagePack float64 (0xcb, byte-swapped).
- k at +0x20 and c at +0x21 are Option of bool (None = 2). The map length is 4 - (k is None) + (c is Some), so both are
  skipped when None.
- m at +0x22 is an Option of a three-way unit enum (None = 3 writes nil); Some calls 0x4d72770, the already registered
  ReferenceOracleMode writer (RE-010-i3912-direct-action-serializers), which writes e, a or d. The probe writer of
  the same enum equals 0x4d72770 outside relocations (offline.log; not claimed again here).

The probe source is

    struct ReferenceOracleConfigChange { m: Option<Mode>, n: Option<u64>, r: Option<f64>,
        k: Option<bool> (skip_serializing_if Option::is_none), c: Option<bool> (same) }

The holder 0x4d737d0 writes keys d and kto. d is written inline with the keys m, n, r, k, c of a plain record (mode
written inline as e, a or d; k and c bools passed to the shared field writer). kto is a container with a BTreeMap arm
and a VecDeque arm (0x5800f40 walks 0x38-byte entries); both build an iterator and call the rmp_serde collect_seq
0x52cada0, whose elements are (key, config change) pairs.

The name follows the ReferenceOracleConfigChange record of the foundation harnesses (trackers.rs), which has the
same keys and option fields. The type name and module path in the node are not established.

Owner
-----
Callers: 0x4d737d0 is called only from the ReferenceOracle writer 0x50bba10 (call at 0x50bbcc2). 0x4d73bb0 is called from the rmp_serde collect_seq at 0x52cada0 (call at 0x52cb170), and 0x4d74060 from the
(key, value) tuple writer 0x53139b0, which that collect_seq calls on its buffered path. The collect_seq writes the kto
sequence of the record written by 0x4d737d0, whose only caller is the ReferenceOracle writer 0x50bba10, registered
under risk by RE-001-p15-reference-oracle-writers. owners.tsv lists 0x4d72770 with inventory risk. The windows are
registered under risk. They are first-party serde derive output, not crate code.

Method
------
The probe is the RE-007-node115-dex-registry-rmp-key-tracker probe (same record set) with three additions:
ReferenceOracleConfigChange, a holder record ConfigsWithChanges { d, kto: Assoc of u64 to ReferenceOracleConfigChange }
and a company record ConfigChangeTwin, the same fields with the last key named w. rmp-serde 1.3.0 is the vendored copy,
unpatched (the key-tracker packet keeps serialize_f64 out of line with an inline(never) control; here r is inline in
the target, so the control is not applied).

Disclosed: ConfigChangeTwin exists only so that the shared Compound serialize_field for Option of bool keeps the key
as an argument. Without it the compiler propagates the constant key c into that helper and both bodies are 7 bytes
short (1175 and 1184; offline.log). The target helper 0x4e0f1f0 has two more callers in 0x4d806b0 that pass the keys
a and w, so the target has the same reason to keep the argument; the record behind 0x4d806b0 is not identified.
The holder key type (u64) is a stand-in: the target VecDeque arm walks 0x38-byte entries, so the real key is 16 bytes.
For the holder, d is its own record type (ReferenceOracleConfig, the same fields as the key-tracker KeyDecay) and kto
is wrapped in a type whose Serialize is inline(always) and calls collect_seq itself. With the shared KeyDecay and the
Assoc Serialize impl the holder is 844 bytes, because both are then kept out of line (offline.log). The probe type
names (ConfigsWithChanges, KtoMap) are probe names; the RE-001-p15-reference-oracle-writers packet calls the
region-1 copy of this record ReferenceOracleConfigs.

Check
-----
    python3 verify.py             committed bodies, operands, literals, every single-byte change rejected
    python3 verify.py --rebuild   compile again (rustc 1.95.0), require the same bodies, run the control
    python3 verify.py --write     compile and write bodies.bin and records.json

The control builds the probe with --cfg no_twin and requires that neither config-change window qualifies; the
holder does not depend on it and still qualifies.

Licence: MIT for the probe. Crate sources keep their own licences.
