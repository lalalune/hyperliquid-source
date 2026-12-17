# RE-005 #3907 — asset metadata with empty margin tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent eaaf1086bdb50388144b27258334bf68aa187587 plus the changes in this commit.
The assigned package previously exposed only one JSON record. Its lib.rs now
shares the record appender with encode_without_margin_tables. The only Cargo
dependency is the existing path to node115-context-encoder for timestamps.
tests/frozen_cases.rs retains its 223 whole-record cases and local profile
checks. tests/adversarial_115.rs adds the empty and repeated universe, maximum
token and invalid first or later timestamp cases.

## Observations

offline.txt records static disassembly, xrefs and whole-body hashes. verify.py
decodes six .eh_frame records using their zR CIE (pcrel sdata4), consumes
each extent and checks direct jumps land on instruction boundaries inside it.
The quoted keys come from RIP-relative references with lengths 8, 12 and 15.

* At 0x2f18910 the writer saves the qword at +0x30, emits an opening brace,
  sets state bytes 0,1 and calls 0x2ec9bd0 with universe at 0x2f1895e.
  Success and zero saved word bypass 0x2ec6470. Its argument otherwise
  starts at +0x18 and the helper tests another +0x18 into that argument.
* The array field loads data and count at +8/+16, emits '[' and skips to
  ']' on zero. Calls at 0x2ec9cac and 0x2ec9cf6 reach the same 0x2f186b0
  record writer. After the first success, remaining bytes are count*64-64.
  The loop emits a comma before each further record and advances by 64.
  Nonzero returns exit via 0x2ec9d46 before closing the array.
* The continuing parent passes +0x38 to 0x2ebb830. At 0x2ebb8d9 a full
  qword enters RSI for 0x2ee1ee0. The unsigned multiply and high-half
  shift implement division by 10000. With M the observed multiplier,
  M*10000 = 2^75 + 432. For any u64 n, 432*n < 2^75, so the extra
  fraction is smaller than 1/10000 and cannot cross a quotient boundary.
  The verifier checks the smaller /100 reduction on all 10000 remainders
  and reads all 100 ASCII pairs at 0x642459 through three references.

## Inference and limits

The zero word is interpreted as empty margin tables. The public API admits
only this case and represents the unsigned integer as u64. Original Rust
types, reachable token IDs, nonempty tables, allocation, native errors and
partial writes remain open. Timestamp rejection is local. This is the JSON
path in the assigned serialization crate. No bincode or endpoint claim.
The first two frozen expectations from RE-005-asset-metadata-encoder-115
supply record bytes in A,B,A order. The driver uses their logical inputs.
Expected framing follows the observed branches and literals. Decimal text
uses the extracted table and reciprocal. No captured code ran.

Catalogue entries node115-i3921-json-perp-meta-2f18910,
node115-w20-serde-json-b-2ec9bd0 and node115-i3921-json-perp-asset-info-2f186b0
already cover the enclosing writers. No new byte registration or gate.
A separate exploratory fee_text build using ends_with("0") and returning
"0.0".to_owned() under rustc +1.95.0 --edition 2024 --crate-type lib -O
--emit obj produced 0x11d bytes (nm -S), versus 322 at 0x44a61d0.
That variant was discarded. No compiler identity or normalization claimed.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Rust 1.95.0. Initial make doctor and make verify
passed at 9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512 before the edits.
Run from the repository root with work/ present.

    d=src/node115-asset-metadata-encoder
    p=research/work-items/RE-005-node115-part-serialization-27-proof
    cargo +1.95.0 fmt --manifest-path "$d/Cargo.toml" -- --check
    cargo +1.95.0 test --offline --locked -j2 --target-dir work/s27/build --manifest-path "$d/Cargo.toml"
    python3 -B "$p/verify.py" > work/s27-replay.txt
    cmp "$p/offline.txt" work/s27-replay.txt
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Proof of change: Six integration tests pass. 10053 tokens across lengths
0 through 3 give 40212 exact comparisons. Inputs include 0 through 10000,
decimal power neighbors through 10^19, 2^32 and 2^63 neighbors and u64::MAX.
In-memory mutations alter the stride, narrow the load and invert the omission
branch after digest verification. All three are independently rejected.

Runtime logs: tests.txt and offline.txt contain the offline results.
Full repository suite and integration review are separate.

## Preserved input for earlier replays

The original [src/node115-asset-metadata-encoder/src/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
