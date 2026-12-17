# RE-015 #3921 · Outcome metadata field omission

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Component info-api.
When should an outcome response include venue and the two fee scales?

## Observations

The verifier reads PC-relative start and length directly from ten indexed
.eh_frame FDEs, decodes the complete spans with Capstone x86-64 Intel syntax
and checks internal direct branch destinations against instruction boundaries.
See offline.log for instruction bytes and addresses. Response table 0x642598
slot 6 leads to 0x2f0123b and calls through 0x2efecb0 to 0x2f16a00.
Its outcomes writer 0x2ec5b60 calls 0x2f16b80 on 160-byte rows.

At +0x48 in metadata and +0x98 in a row, let x be the loaded word and S
be bit 63. TEST sets SF and NOT leaves SF unchanged. CMOVNS selects x OR S
for clear SF and retains the complement for set SF. JE skips the keyed
writer when that result equals S. A set SF gives a complement with bit 63
clear, so only the all-zero input skips. The row independently skips venue
when the first word at +0x78 equals S. A second body at 0x2f16d90 has the
same three row operations (venue test, fee test and fee call).

Both fee keys reach 0x2ebfd30 then 0x2edf980. MOVSD loads the value and
the relative relocation at 0x64e5bd8 resolves to 0x44a61d0. The fixed
precision template and quote writes connect this to the [previously
verified amount formatter](../RE-015-node115-delegator-summary-json/README.md).

## Interpretation and implementation

The venue sentinel is consistent with absent Option<String>. An empty
present string retains the key. The two binary64 inputs must retain their
sign bits through the presence decision. Both negative zero and tiny
nonzero amounts can therefore emit "0.0". The previous public String fields
could lose this distinction after formatting. They now take f64 and use
response::wire_amount. This changes the Rust construction API and removes
Eq from the two types and SettledOutcomeSnapshot. The existing populated
handler fixture now supplies numeric fees. No dependency changes.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64 rustc 1.95.0, 96 passed, zero failed or ignored. Base make doctor and make verify passed. Doctor reports exact rebuild unavailable. Existing global-constants unused import warning. The initial baseline scratch build lacked two transitive codecs. before.sh now links both locked path dependencies.
- Proof of change: before.log shows three surplus keys for absent venue and positive zeros. Compare the final case in offline.log. Five Rust cases check 15 presence decisions and the Rust assertions check formatting. Inverting the actual short JE at 0x2f16ad2 on a private copy is rejected.
- Runtime logs: before.log and offline.log contain offline Rust output and static evidence only.

Run from the checkout root with the authenticated artifact and index.

```sh
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/info-api/Cargo.toml
P=research/work-items/RE-015-node115-part-info-api-01-proof
bash "$P/before.sh" >work/info-before.log
cmp "$P/before.log" work/info-before.log
python3 "$P/verify.py" >work/info-replay.log
cmp "$P/offline.log" work/info-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The baseline uses the base info-api tree with unchanged local dependencies.
No captured execution, normalization or compiled identity credit. This
checks selected success-path branches, without proving other row fields,
nonfinite formatting, all indirect edges or the caller of 0x2f16d90.
Next trace the quoteToken writer at 0x2ec25a0 before claiming row parity.
