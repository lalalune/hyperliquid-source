# RE-005 #3907 · completed replay Tx diagnostics on #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Serialization worker part-serialization-12. Compared on checkout
`5b43092ef2a0c940c8779189425159777cd00627` plus this change.
All addresses below are ELF VAs. [Offline log](offline.log) includes tool
versions, raw bytes, disassembly and Rust results.

## Question and change

Does a completed Tx whose declared length exceeds the available body reach
the byte-vector diagnostic or the budget error? The existing completed API
returns a structural missing-byte count for an admitted short body. The
new diagnose_completed_payload in src/node115-replay-completed-payload/src/lib.rs
preserves the decoder category alongside consumption and charge. Both
entry points share plaintext and size-prefixed LZ4 selection. The existing
DecodedPrefix error type remains the default. The diagnostic uses the
client-block-success decode_replay_frame child directly on the selected span,
without a second parse. Its PayloadError is separate from TCP framing errors.

The crate's first_block and gate units use structural Block projections.
Attachments uses l1-shared for fixture digests. Conversion and retained_batch
model later cursor and continuity checks. None determines this diagnostic.
Clock text, TCP framing and these downstream units are unchanged.

## Observations

The verifier reads six .eh_frame records directly using indexed FDE addresses,
then checks selected instructions with Capstone x86-64 detail enabled.
The [producer limit trace](../RE-017-node115-replay-reader-limit-origin/README.md)
supplies the context for the 0x5a80918 store. The [wrapper trace](../RE-017-node115-replay-payload-pair/README.md)
links the producer to the three checked calls into 0x4eff5f0 with mode 1
and initial charge zero.

* At 0x4eff60c the tag reader charges four. Tag 1 reaches 0x4eff642 with
  the saved reader. The blob helper calls 0x5821250 at 0x5824b79, charging
  eight. The signed table entry at 0x935be4 takes marker fd to 0x58212c2,
  a little-endian qword load and nine-byte advance.
* The carry branch at 0x5824b99 skips the charge store at 0x5824b9f.
  Otherwise the store precedes the unsigned inclusive check at 0x5824ba6.
  Both failures write 2. Only admitted lengths reach the remaining-length
  subtraction at 0x5824bd8. Borrow writes 1 before any body advance.
  The caller branches at 0x4eff64e and forwards AL at 0x4eff78d.
* The test changes only the length of a four-byte Tx body, including 4 to
  5. The structural API reports one missing byte for 5. The diagnostic
  reports InvalidBytesLength. Both consume 10 bytes and charge 17.
  At 9,999,988 the same short-body branch is reached. At 9,999,989 the
  stored charge is 10,000,001. The final pair straddles u64 carry and
  distinguishes a stored maximum from a retained charge of 12.

## Interpretation and limits

The names for 1 and 2 follow the existing child decoder. The comparison
projects the checked branches to six synthetic lengths and compares category,
cursor and charge with Rust in both modes. It assumes normal allocation on
success. No target execution, compiler identity, normalization, byte credit
or gate change. Short integer fallback paths and Block option diagnostics
remain outside this proof. Next check the short marker fallback cursor.
An initial verifier run expected a signed spelling for the add immediate at
0x582129b. Capstone prints 0xffffff05, as retained in the log.

## Evidence

Change types: non-ui

Test results: 29 crate tests passed, including two new tests. From repo root run

```sh
p=research/work-items/RE-005-node115-part-serialization-12-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-replay-completed-payload/Cargo.toml
python3 "$p/verify.py" >work/tx12-recheck.log
cmp "$p/offline.log" work/tx12-recheck.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: tests/tx_diagnostic.rs compares the existing structural path
and new diagnostic path, including a compressed capacity rejection.

Runtime logs: [static comparison and offline test output](offline.log).
