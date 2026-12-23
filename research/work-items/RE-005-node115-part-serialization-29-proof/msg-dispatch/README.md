# RE-005 #3907 · Which Msg tag reaches the header reader?

Serialization fork, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2754fa99855c0f2907da93feb1e7106cc73608b6.

## Reproduce

From the root with the tools logged in offline.txt run

    d=research/work-items/RE-005-node115-part-serialization-29-proof/msg-dispatch
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only static ELF analysis and local Rust. Two optimized object reports
must agree. Logs remove the checkout prefix. Hashes of source are snapshots.

## Evidence

Change types: non-ui

Proof of change: src/node115-bincode-container-codec/src/lib.rs previously
exposed separate address and scalar readers. decode_msg_prefix composes
them and reports the range error before any payload read. The address
role is inferred from the identical 20-byte helper used by parent-rows.
ELF VAs in offline.txt cover the entry and invalid-tag block within
[0x2b6aea0,0x2b6bae9). Calls at 0x2b6aec6 and 0x2b6af16 test success
byte 18. Unsigned tags above six reach 0x2b6b1f0 with found in r8d.
The object references match all 3 name and 16 range bytes. Signed
offsets at 0x604ba4 select seven blocks including tag 2 at 0x2b6b104.

Test results: 40/40 debug and release including tests/msg_dispatch.rs.
Limits 0..23, all truncations of the five-byte form, widened small tags,
large invalid tags and reserved marker cursor behavior checked. Shared
make verify exited 2 at the unrelated perp_trade_limits.rs digest.
Catalogue check started separately. Runtime logs: offline.txt.

## Comparison and limits

Raw equal bytes at identical offsets for full FDEs were 102/102 at
0x2cd7d20, 223/243 at 0x2cd79c0 and 280/293 at 0x5822490. All 638
match with S+A-P at PC32 and GOTPCREL fields, no masks. Two 16-byte
tables placed from object PC32 relocations match. RELATIVE records
resolve the slow and error slots. Each exact comparison rejects a
first-bit flip. Error helper 0x5822700 matches only 5/14 raw despite
identical disjoint stores. The tag store comes last in the object.
No compiler provenance, overall caller identity, linked build, unwind
identity, new registration or gate claimed. Next compose tag 2 through
return and verify the shared suffix has no additional reader call.
