# RE-010 · #3912 · From the node #115 writer to both recovery paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bec5806c1539195671c84daa7cacdccec4989dde`. This comparison follows
the 256-bit signature chain ID from the original MessagePack output
through the reconstructed Rust codec to the public recovery arguments.

[vectors.py](vectors.py) interprets writer dispatch at ELF VA `0x2bce570`
for each of the 20 typed actions using the synthetic records from the
[EIP-712 comparison](../RE-005-i3912-eip712-action-wrappers/README.md).
The same action index selects the corresponding [multisig receiver](../RE-010-i3912-payload-recovery/README.md).
The two digest columns come from the matching type builders in the
prior replay. All 160 writer outputs contain the minimal hexadecimal
chain ID with a lowercase 0x prefix. The eight cases per action cover
map and array forms in both binary and human-readable modes, with two
chain IDs per combination.

The [Rust test](../../../src/action-wire/tests/signing.rs) checks the
decoded native little-endian limbs and action tag, reproduces the
original bytes and takes both signing paths. Each of the 320 calls
must pass the recorded digest and normalized signature arguments
exactly once. The public curve is a test double. The samples have
nonce or time 5, mainnet chain selector and no vault or expiry.

## Evidence

Change types: non-ui

Test results: Linux x86-64 at the base above plus this change, rustc
1.95.0. All 87 module tests passed, including the new replay, and
Clippy passed with warnings denied. All 160 one-byte truncations
were rejected by the reconstructed decoder.

Runtime logs: [offline results](validation.txt) and [wire and digest
vectors](vectors.tsv). Run from the root with cached dependencies.

```sh
d=research/work-items/RE-010-i3912-chain-id-roundtrip
uv run --offline --with pyelftools==0.33 python -B "$d/vectors.py"
cargo +1.95.0 test --locked --offline --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 clippy --locked --offline --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The target evidence establishes canonical writer output and digest
values. The truncations are Rust decoder controls. The target parser's
acceptance of alternative forms remains open. The next check is to
compare the decoder with independent reader paths. No captured executable
ran, and this packet adds no byte windows or identity credit.
