# RE-004 #3929 - TokenInfo MessagePack decoders (assets)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is read as data, never executed.

## Result

| Start | End | Bytes | Function | Non-relocation bytes equal | Relocations |
|---|---|---:|---|---:|---:|
| 0x1805380 | 0x1806075 | 3,317 | TokenInfo __Visitor::visit_seq over serde value::SeqDeserializer (bytes, rmp_serde::decode::Error) | 3,053 / 3,053 | 66 |
| 0x1a83670 | 0x1a86f3f | 14,543 | rmp_serde Deserializer::any_inner for the TokenInfo __Visitor | 13,591 / 13,591 | 238 |
| 0x2f89c10 | 0x2f8a905 | 3,317 | second image of the visit_seq (called from any_inner 0x3176ce0), same compiled body | 3,053 / 3,053 | 66 |

The functions are compiled from source (harness/, Cargo, rustc 1.95.0, release, ThinLTO, 16 codegen units),
unlinked, and compared with the complete #115 .eh_frame FDEs: every byte outside the relocation fields is equal
(offline.log). Calls resolve to one #115 destination per compiled callee; GOT slots resolve to the named
import; 4 jump tables in any_inner match entry by entry and 40 read-only operands are byte-equal. 90 data
operands (string and vtable references) are recorded as unchecked in records.json.

Registry: 0x1805380 and 0x2f89c10 are newly registered here (node115-re004-token-info-rmp-1805380,
node115-re004-token-info-rmp-2f89c10; the second resolves every call to its own #115 callee copies). 0x1a83670 was
already registered from source by another session (node115-alt-decode19-1a83670, RE-008-alt-token-info-decoders,
same rebuilt body SHA-256); this packet re-confirms it and does not register it again.

Owner: assets (owners.tsv rule own-type, TokenInfo reviewed). The caller of 0x1a83670 is the registered
Vec<TokenInfo> visit_seq at 0x267cb10 (serde-family-b).

## What changed against the earlier harness

harness/ is a copy of research/work-items/RE-008-alt-top-state-trackers/harness with one edit in
l/src/trackers.rs, the TokenInfo field list:

- Only annotation keeps serde(default). #115 raises invalid_length for every element index 0 to 11 in
  visit_seq (calls to 0x17fbb40 with esi 0 to 11), so deployer, evm_contract, full_name, seeded_usdc and
  frozen_users have no default.
- frozen_users is Option<BTreeSet<User>>. The #115 code tests a 64-bit tag with values 0 (no set), 1 (set) and
  2 (error), which is the layout of Option<BTreeSet<User>> inside Result; a three-state enum (as inferred by the
  TokenInfo writer packet RE-001-node115-token-info-writers-dual) gives Err = 3 and does not match.

Control (offline.log): the unmodified RE-008 harness built the same way compiles these functions to 3,156 B
and 14,988 B, so neither matches.

## Observations, inferences, limits

- Observed: the two bodies above, their relocation destinations, and the controls in offline.log.
- Inferred: the serde field order and the two field properties above are the node source; the Rust paths and
  the names of the other types are the harness own (other types of the same layout give the same code).
- Not claimed: the copies of the same shapes at 0x2f89c10 and 0x3176ce0 / 0x4b11390 (other images of the decoder
  with other callees) are left to the copy registration job; the 0x47dc830 visit_seq (3,494 B) is a different
  variant and does not match (negative in offline.log).
- Build note: rustc 1.95.0 must be used (cargo +1.95.0). The box default 1.97.1 lays out
  Result<_, rmp_serde::decode::Error> with the Ok niche at 0xff instead of 9 and never matches.
- The rebuild names PLT32 calls to internal functions, which are relocated against their own section symbol,
  by that section (functions() in rebuild.py); fde_packet.py itself is unchanged.

## Replay

    python3 -B research/work-items/RE-004-node115-token-info-rmp-decoders/rebuild.py --check
    python3 -B research/work-items/RE-004-node115-token-info-rmp-decoders/rebuild.py --rebuild
    python3 -B research/work-items/RE-004-node115-token-info-rmp-decoders/rebuild.py --negatives
    python3 tools/run_tests.py --only tests/test_token_info_rmp_decoders_115.py

--rebuild needs the vendored crates under src/ (offline, locked). No gate changes.
