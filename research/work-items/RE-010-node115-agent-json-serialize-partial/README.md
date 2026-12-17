RE-010 #3914 (l1-shared): MainAgent and ExtraAgent pretty-JSON Serialize, PARTIAL
==================================================================================

Target: node #115 (a6e2897c...5301). Two complete .eh_frame FDEs, both Serialize::serialize monomorphized for
&mut serde_json::Serializer over &mut Vec of u8 with PrettyFormatter. Status: **partial**. No window is
registered and no byte credit is claimed.

| function | FDE | target bytes | rebuild bytes | insns target/rebuild | diff lines (strict / branch labels masked) |
|---|---|---|---|---|---|
| MainAgent | 0x3be9170..0x3be9435 | 709 | 709 | 173 / 174 | 57 / 11 |
| ExtraAgent | 0x3be99b0..0x3be9cb5 | 773 | 773 | 192 / 192 | 20 / 16 |

All numbers come from `verify.py` (output in offline.log, full instruction diffs in records.json). verify.py
builds harness/ twice with cargo +1.95.0 --offline --locked, checks both builds are equal, then compares
capstone instruction streams with alignment padding set aside, callees mapped by name, GOT slots resolved
through RELATIVE / GLOB_DAT relocations and other rip-relative data operands masked. It never runs either ELF.
The strict count compares in-body branch targets as instruction indexes, so one inserted instruction in
MainAgent shifts every later label; the masked count drops those labels.

Observations (target bytes)
---------------------------
- Callers: 0x3be9170 is called from 0x4660f4d and 0x3be99b0 from 0x4666d9f (serde_json map-value code).
- Both call impl-serde serialize_raw at 0x3ee7590 (already registered as node115-re008-hex-3ee7590,
  foundation dependency) for the a field, serialize_key 0x4713ba0, serialize_entry 0x46576f0 (v value), and
  RawVec reserve 0x43bd910; ExtraAgent also calls serialize_entry 0x4663600 (n value).
- Residue, identical in kind in both functions: the target reads the valid_until Option tag from self after
  the opening-brace write (cmp dword ptr [rbx], 0 / lea rcx, [rbx + 0x18] then cmp dword ptr [rcx], 0); the
  rebuild loads it into ebp at entry and tests the register. The opening-brace write then allocates one
  register differently (4 lines).

Inference (source shape, harness/l1/src/lib.rs, module agent_tracker)
---------------------------------------------------------------------
Same types as packets RE-010-node115-main-agent-serialize-identity and
RE-010-node115-agent-serialize-borrowed-identity: MainAgent { v: Option of Time, skip if None; a: H160 } and
ExtraAgent { n: String, skip if empty; v; a }, serialized with serde_json::to_writer_pretty. The l1 crate
needs codegen-units = 16 and serde_json 1.0.154 with raw_value and unbounded_depth: with these the
serialize_raw instance stays outlined, as in the target, and both sizes match.

Unknowns
--------
- Why the target does not keep the tag in a register. Untested hypotheses: different MIR or LLVM value
  merging of the two Option::is_none reads (length count and skip check) in the node build, or a register
  allocation difference from context not modelled here. Nothing in this packet proves either.
