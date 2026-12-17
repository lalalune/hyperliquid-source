# RE-001 #3906 · Foundation 49 · CID address errors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `1ea8993f74015a72e62f4db038bac89fd5754044`.
This extends [the success projection](../RE-001-node115-cid-address-reader/README.md)
in `src/node115-base/src/address_text.rs` and `tests/cid_address.rs`.
The parser uses Rust str and byte slices. The integrated CID path uses
`node115-shortstring-intern::build_rows`. The separate wallet wrapper keeps
its ASCII and fixed-width checks.

## Observations

The decoded FDE at 0xcb1bd0 covers [0x150d640,0x150d941). Within caller
FDE 0x1051014, 0x155cdc2 calls through RELATIVE slot 0x64e0b88 into this
reader and branches to 0x155ce45 for output tag one. All three early
failures converge at 0x150d925 and set that tag at 0x150d929.

* 0x150d658 and 0x150d679 branch to 0x150d85c on insufficient bytes before
  and after considering the lowercase prefix. The latter threshold is 40.
* After subtracting 40, 0x150d68a skips the boundary load for zero excess.
  Otherwise 0x150d68c compares the first suffix byte with 0xbf using signed
  JLE. Bytes 0x80 through 0xbf go to 0x150d846 before any padding comparison.
  The second signed check at 0x150d72c uses JL against 0xc0.
  The error path passes 0x465c38 and length 15 to 0x14cbe40.
* 0x150d6a3 compares a decoded padding character to 0x30. JNE selects
  0x150d895. Padding and short paths use 0x465c47 and 0x465c77 with
  respective descriptors 0x61 and 0x3d, shared formatter 0x14ce760,
  template c0 00 and a call through 0x64df6e8.

## Interpretation and limits

The odd descriptors fit Rust tagged literal lengths (shift right one),
giving 48 and 30 bytes, ending exactly at the next literal and NUL
respectively. The replay reads all three strings directly from the ELF.
On valid UTF-8 the signed test means the split cuts a scalar. Checked
string splitting preserves this error even if a preceding character
would fail padding. A byte scan suffices for subsequent ASCII-zero equality.
The old byte split conflated both errors. Successful decoding is unchanged.
Native allocation, formatting internals, downstream hex diagnostics and
machine-code identity remain open. No registerable compiler window or gate
change is claimed for either FDE.

## Evidence

Change types: non-ui

Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e). Baseline make doctor and make verify passed. Both added
tests failed against the base parser. All four focused tests and all
243 default-feature crate tests passed with the change.

Proof of change: The verifier checks FDEs, direct jump destinations,
selected operands and RELATIVE links. An in-memory JLE to JG corruption
is detected independently of the digest. The optimized Rust probe runs
2,002 comparisons against the static interpretation, including every
continuation byte, interior offsets for two to four byte scalars, bad
padding, short inputs and exact-width success. No captured code executes.

Runtime logs: [Static disassembly and differential](offline.log) and
[focused before and after output](tests.log). From the repository root
with work/ present, run

```sh
make doctor
make verify
p=research/work-items/RE-001-node115-part-foundation-49-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" | diff -u "$p/offline.log" -
cargo +1.95.0 test -j 2 --offline --locked --manifest-path src/node115-base/Cargo.toml --test cid_address
cargo +1.95.0 test -j 2 --offline --locked --manifest-path src/node115-base/Cargo.toml
```
