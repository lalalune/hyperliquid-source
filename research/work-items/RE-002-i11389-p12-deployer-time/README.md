RE-002-i11389-p12-deployer-time
===============================

Status: two more copies of the MessagePack writer of the exchange outcome deployer record are relocation-qualified
against node #115 (issue 11389, part list vendored-crates-p12). Partial work toward the exchange identity gate; it
does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (verify.py; raw output in offline.log)
---------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site |
| --- | ---: | ---: | ---: | --- |
| 0x4d7b9d0 | 559 | 491 / 491 | 17 | 0x527b8e0 in node115-node115-rmp-direct-pairs-527b5d0 |
| 0x275b160 | 559 | 491 / 491 | 17 | 0x2241b76 in node115-i3929-rmp-map-seqs-2241880 |

- Both copies have the same code apart from call and RIP-relative displacements. Each takes (out, &record,
  &mut rmp_serde::Serializer<&mut Vec<u8>, _>), reads the struct-map flag at serializer +0xb, writes a map or
  array header of length 5 and, in named mode, the keys at, ndo, vnm, a, sd (linked bytes checked).
- They differ from the registered copy 0x3c0ad30 (551 B, RE-010-i3919-outcome-deployer-serialize) only in how
  the field at (Time) is written: here the Time newtype is folded and the writer calls collect_str directly
  (0x5307510 and 0x227e960, the 337-byte collect_str helpers) with a reference to the NaiveDateTime, as the
  folded MainAgent copies of RE-001-i3925-p01-agent-time-inline do.
- Every relocation destination is bound: rmp 0.8.14 write_map_len, write_array_len, write_str and write_uint,
  rmp-serde serialize_bool, the L1Map writers 0x53638e0 and 0x2d55f50, and the five key strings.
- Two clean builds agree. Every 1-bit flip of the linked bytes and every renamed relocation symbol is rejected.

Method
------
probe/ is the RE-010-i3919-outcome-deployer-serialize probe with one change: Time is a derived newtype
(derive Serialize) instead of a hand-written impl that calls the out-of-line emit helper. Then
serialize_newtype_struct folds into the record writer and only collect_str stays out of line. The relocation
fields of the rebuilt bodies are compared, not copied: verify.py builds the probe twice, takes each relocation
symbol from the object file and checks that #115 links the same destination for the same symbol
(operands.json was written once by verify.py --discover from #115 and is then checked by every run).

Inferences
----------
- Owner: the record is first-party exchange state (outcome deployer row of the Address-keyed deployer map), so
  the windows go to component exchange like 0x3c0ad30. owners.tsv marks both as lead crate:rmp_serde only by
  caller rule; the writer body is the derived Serialize of the first-party type.
- The Rust field names (registered_at, next_outcome, venue_name, active, sub_deployers) are guesses; only the
  serde names are linked.

Reproduce
---------
    cd research/work-items/RE-002-i11389-p12-deployer-time
    python3 verify.py
    cargo +1.95.0 test --release --offline --locked --manifest-path probe/Cargo.toml
    sha256sum -c MANIFEST.sha256
