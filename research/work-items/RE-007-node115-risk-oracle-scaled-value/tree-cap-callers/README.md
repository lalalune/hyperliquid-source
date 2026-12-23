# RE-007 #3916 · Present open interest caps with tree-backed oracle values

Component risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent MIT Rust.
The parent reconstruction stopped at the product. RE-007-node115-oracle-notional
listed three callers. RE-010-node115-set-oi-caps-resolve exercised the first
with ring OI and excluded tree OI. Here the new library in
`src/node115-risk-oracle-scaled-value/src/lib.rs` uses the existing helper
and extends through the decision for all three caller copies.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), existing Cargo.lock and no downloads, run

```sh
d=research/work-items/RE-007-node115-risk-oracle-scaled-value/tree-cap-callers
cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml
python3 -m unittest tests.test_risk_oracle_scaled_value_115
python3 "$d/replay.py" > work/i3916-replay.txt
diff -u "$d/offline.txt" work/i3916-replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The replay uses two Cargo release library builds in separate target directories
and rustc --edition=2021 -O probes. Only the new Rust runs natively.
The repository x86_115 static instruction model reads the pinned ELF and
synthetic heap. No captured execution. No normalization or byte registration.

## Evidence

Change types: non-ui

Test results: One Cargo test and five existing Python tests passed.
Both release archives hashed identically. All 35 cases agreed across
three callers (105/105 decisions). The baseline catalogue check failed
at tools/byte_progress.py:498 on overlapping windows, including duplicate
data registrations at 0x63f3c50 in dep-sysroot-data-sections.json and
dep-rust-std-foundation-vaults-relro.json. No registry edits.

Proof of change: The new present-cap projection distinguishes a low cap,
an excessive unsigned cap and the common invalid-product/below-half exit.
The log columns give asset, signed value, factor, unsigned cap, modeled exit
and Rust result. The height-one fixture selects the root key 10006, left
and right leaves or a missing key, with distinct unselected values.
Rust uses the same logical keys without assuming identical allocation layout.

Runtime logs: [offline.txt](offline.txt) includes raw instructions, data,
complete FDE hashes, commands via [replay.py](replay.py), and controls.
The FDEs start at ELF VAs 0x2c4efa0, 0x55bbaf0 and 0x55bc580 and each spans
2691 bytes. Starting at +0x2bd with R14=1, RBP=cap, R12=book, R15=asset,
the unsigned upper and lower checks branch to +0x6f2 and +0x974 before
any lookup. The call at +0x2ed resolves via RELATIVE slot 0x64e7ca0 to
0x4485840..0x448599f. The tree uses full keys at node+8, values at +96,
length at +186 and children at +192. The row factor uses asset modulo
10000. The helper is modeled through return, including signed overflow.
Invalid tag and failed signed comparison both go to +0x5a6. The diagnostic
at 0x60e3f1 identifies the half-open-interest condition. Success preserves
(asset, 1, cap) in RSI, RDX, RCX at +0x3a0 before insert (0x2dbefa0
for the first, 0x4dd3d10 for the other two).

## Implementation and comparison

CVTSI2SD precedes multiplication by 0.5 (0x459490) and CVTTSD2SI.
With nearest-even conversion, every i64 gives a finite half within ±2^62.
The clamp cannot intervene. At 2^53+3 integer division would allow
2^52+1, while all three reject it and allow 2^52+2. Changing JGE to JG
rejects equality. Shifting the child displacement from 192 to 184 turns
a right hit into a miss and incorrectly allows a below-half cap. Mutations
apply only to the in-memory decoder.

## Results and limitations

Names and economic roles are inferred. No decimal denomination, complete
caller identity, map mutation, error allocation, unwind, nondefault rounding
or whole-ELF claim. No gate change. Next compare the second insert target
0x4dd3d10 with the first at the tree conversion boundary.
