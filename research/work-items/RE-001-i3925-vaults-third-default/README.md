# RE-001 #3925 · Vault amount fallback constructor

Target Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `03277004f0a6849323ff9bb44abe6c78e3a66f72`. Static only. MIT.

The [original Rust reconstruction](../RE-001-node115-vault-weight-update/third-default/README.md)
from 7dd8555d5d had a standalone rustc comparison. The mapped inventory
listed this constructor as unregistered. This packet checks the locked Cargo
crate, validates the initializer call and registers one complete FDE.

## Evidence

ELF VA [0x3714110, 0x3714141) equals the 49-byte STT_FUNC for
`ThirdValue::default` from `src/node115-vault-weight-update/amount.rs`.
Two fresh builds produce the same symbol and raw bytes. The entire function
occurs once in .text and has no relocation fields, masks or external
references. [body.hex](body.hex) comes from the object section before
comparison. [comparison.json](comparison.json) pins inputs and body hashes.
Flipping one bit in each byte rejects 49/49 controls. Changing the packed
year in a separate build changes offset 16. The earlier store-first layout
control still differs at 32 offsets.

The allocation to vaults follows the [amount path](../RE-010-node115-vault-indexed-amount-e2e/README.md).
The registered caller at 0x44a95da uses slot 0x64e6498 to the third lookup
at 0x369a210. The lookup selects 0x64fb8b0 and checks the state at +56.
Its once call uses 0x6468ce8 (vtable) and 0x6468d10 (Location). The
verifier checks both method slots, the once driver and the single relative
relocation to the constructor. Interpreting the existing std closure at
0x36ccbc0 on a scratch cell follows the call at 0x36ccbe2 through its
initial word and installs the result. The closure and generic lookup
receive no credit here. The first-party default is shared with the
[Bole reply path](../RE-004-bole-user-reply-115/README.md).

The final twelve initialized bytes agree with midnight on 1970-01-01.
The Rust constant uses the year, ordinal and common-year weekday flags in
the format also modeled by `src/node115-daycount-date` and Chrono 0.4.38
(`src/node115-base/vendor/chrono-0.4.38/src/naive/internals.rs`).
The field meaning remains inferred. Four trailing padding bytes carry no
semantic claim. The scratch call models a normal initializer invocation.
Once synchronization and poisoning remain outside this check.

## Replay

From the repository root with Python 3.12.3, pyelftools 0.33 and Cargo
1.95.0 on Linux x86-64. The verifier uses cargo rustc --release --offline
--locked --lib with --emit=obj in fresh directories. The one-time
--register option refuses a previously occupied interval.

```sh
p=research/work-items/RE-001-i3925-vaults-third-default
python3 -Bu "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-vault-weight-update/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-vault-weight-update/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) trims local paths. The #115 identity gate
remains open. The enclosing lookup at 0x369a210 still needs an independent
full-body comparison.
