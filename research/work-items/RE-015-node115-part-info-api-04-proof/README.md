# RE-015 #3921 / info-api / part-info-api-04

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The exact tested parent plus source hashes are in checks.log. The submission
identifies the commit containing this packet. Static ELF inspection only.

## Change and scope

RE-005-info-request-value-115 covered outgoing values. The previous lib.rs
had no incoming unit visitor. This adds src/unit_content.rs with decode_unit_request for buffered
content after tag extraction. The crate uses std only. frozen_values.rs
exercises the 190 existing cases and adversarial_115.rs covers outgoing edges.
unit_content.rs adds spelling, ignored map fields and sequence boundaries.
The RE-012 visitor defaults packet used unit placeholders. Here the verifier
pairs each actual diagnostic with its outgoing tag and checks both returns.

## Observations

verify.py reads actual .eh_frame records and decodes six full extents.
offline.log gives unmasked body hashes, instruction counts, selected instructions
and rows ordered by slot, decode entry, visitor call, encode entry, tag call,
diagnostic and canonical string. VAs are ELF virtual addresses.

* The matcher references 55 relocated slices at 0x643a9e0. Of 55 signed
  offsets at 0x5f46ac, 14 arms call 0x1fd1cd0. Their zero returns store
  2^63 + slot - 1, while errors store 2^63 + 54 and a pointer at +8.
  The sign-mask expression at 0x273bf43 recovers the successful slot.
  Each corresponding 0x5f45d0 destination builds a one-entry map and passes
  type and the same relocated spelling to 0x26ec2b0. Slot 41 pairs
  AllBoleReserveStates with allBorrowLendReserveStates.
* Visitor table 0x5da5b0 entry 21 uses 64-byte pairs. The empty path jumps
  to finalization. The loop calls 0x21d8eb0 twice per pair and advances
  the cursor to the end on exhaustion. 0x21def40 returns zero for equal
  cursors. Entry 20 uses 32-byte elements and tests the original length
  after cleanup. Zero succeeds. Nonzero passes that length and expected
  zero to 0x2cf1300, which references the invalid length format at 0x44a7ff.

## Interpretation and limits

These are consistent with buffered map and sequence visitors. Valid extra
map pairs are discarded and a sequence must have no remaining elements.
NotUnitTag is local routing for the other 41 tags or unknown text.
No claim about raw JSON acceptance, aliases, duplicate type handling, HTTP
sequence reachability, malformed native layouts, drops during unwind, or
field decoding for other variants. Selected CFG paths and helper calls were
checked statically. No captured execution, compiler identity, registration
or gate change. The two dispatch FDEs remain comparison leads only.
The visitor and map end already have partial library comparisons on main.

## Evidence

Change types: non-ui

Test results: See checks.log and offline.log. From the checkout root run

    p=research/work-items/RE-015-node115-part-info-api-04-proof
    c=src/node115-info-request-value
    make doctor
    make verify
    cargo +1.95.0 test -j2 --offline --locked --manifest-path $c/Cargo.toml
    cargo +1.95.0 test -j2 --release --offline --locked --manifest-path $c/Cargo.toml
    rustfmt +1.95.0 --edition 2024 --check $c/src/unit_content.rs $c/tests/unit_content.rs $p/probe.rs
    python3 -B $p/verify.py | diff -u $p/offline.log -
    (cd $p && sha256sum -c MANIFEST.sha256)

Package-wide cargo +1.95.0 fmt --manifest-path $c/Cargo.toml -- --check
reports pre-existing differences only in tests/adversarial_115.rs.

Proof of change: The optimized Rust probe receives the target strings, checks
the returned variants, canonical output and five content cases per unit.
Swapping decode slots 5 and 10 violates the niche check. Inverting the JNE
in a copy of the sequence guard preserves the destination and fails decoding
against the required condition. Neither mutation touches the artifact.

Runtime logs: offline.log records the comparison and both negative controls.
checks.log records the offline Rust runs. Full integration suite deferred to reviewer.

An initial lib.rs edit failed make verify because the preserved RE-005
manifest pins that file and Cargo.toml. Both remain byte-identical.
The integration test and probe import the new module by path against the
real crate. Public re-export from lib.rs remains pending coordinated work.
