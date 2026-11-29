# RE-005: map the node #115 `twapOrder` signing writer fields

- Component: `serialization` / RE-005.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Related: [#3912, Action wire and signing](https://github.com/lalalune/hyperliquid-source/issues/3912).
- Claim status: static observations plus three synthetic, details-absent
  `twapOrder` signing vectors run through the #115 wrapper and original
  instruction bytes in the offline interpreter. No captured process is run.

## Finding

The `0xaa` signing-dispatch arm is traced to writer `0x3c20f20` by the separate
[#7926 packet](https://github.com/lalalune/hyperliquid-source/pull/7926). This
packet traces the selected writer's ordinary nested `twap` fields and compares
them with the different action-wire copy `0x3c213c0`, previously mapped by
[#4383](https://github.com/lalalune/hyperliquid-source/pull/4383) and
`RE-010-node115-twap-action-wire`.

Both bodies read these fields from the input record passed in `r14`:

| Encoded key | Input record field | Static evidence |
| --- | --- | --- |
| `a` | u32 at `+0x48` | `mov r12d,[r14+0x48]` / `mov r13d,[r14+0x48]` |
| `b` | byte at `+0x4c` | zero-extended byte load |
| `s` | u64 at `+0x38`, passed as the quantity value to decimal formatter `0x41c57f0` | qword load and direct formatter call |
| `r` | byte at `+0x4d` | zero-extended byte load |
| `m` | qword at `+0x40` | qword load, retained across the formatter call, then passed to the unsigned writer |
| `t` | byte at `+0x4e` | zero-extended byte load |
| `details` | forwarded input record and writer | signing copy calls `0x3c4b7f0`; action-wire copy calls `0x3c4baf0` |

The signing writer's map-key references occur in the order `a`, `b`, `s`, `r`,
`m`, `t`, then `details`. The first six fields use the same record offsets and
key labels as the action-wire copy. This is a static layout correspondence;
different writer implementations and different details callees mean it is not
an instruction-equivalence or runtime-behavior claim. The action-level
`type: twapOrder` handoff is established separately by #7926.

## Evidence and limits

The static verifier checks the pinned ELF identity, the serializer-to-dispatcher call,
the `0xaa` jump-table entry, the direct handoff to `0x3c20f20`, exact
`.eh_frame` extents and body hashes for both writer copies and their details
helpers. It also checks instruction anchors for the input loads, direct call
targets, field-label bytes and the signing writer's ordered RIP-relative label
references. Its mutation self-test flips seven anchors and requires rejection.

The new offline verifier exercises the supported wrapper `0x36aa9a0` with
synthetic `twapOrder` inputs, including quantity 0, 123456789 and `2^63-1`,
different action selector tags, nonce/expiry variants, and a synthetic vault
address. It uses the fixed original-byte helper closure and runs the original
Keccak update/final/permutation bodies in the interpreter. For every vector it
compares the captured update bytes with an independent Rust
`node115-twap-action-wire::order(..., Mode::Map)` oracle plus the separately
specified nonce/vault/expiry suffix, then checks the returned digest with the
independent Python Keccak implementation. The exact command and vectors are in
`twap_order_signing_vectors.json`.

| Synthetic input | Result tag | Captured update bytes | Digest |
| --- | --- | ---: | --- |
| quantity 123456789, expiry present, no vault, selector 3 | `0x61` | 68 | `99e26679077c80ee20d463a6920656476d218ec40cb4b5a6e9fb6a54e1281405` |
| quantity 0, no expiry/vault, selector 1 | `0x62` | 50 | `b79b667a27b14670a0a969eade3efe81726d3d26c42780ed20b0f83bd175db3b` |
| quantity `2^63-1`, expiry and 20-byte vault, selector 2 | `0x62` | 110 | `ef8c647ed64b149ab5e0ad4aac94cdf6f59ae15934ba4b55eec66c99a33fc6b0` |

Limits: the exercised `details` option is absent; the nested `details` writer
and present-details paths remain unresolved. These synthetic vectors do not
establish arbitrary caller validity, every selector/suffix combination,
runtime reachability, production behavior, or whole-component equivalence. No
component gate is requested. This is offline instruction emulation authorized
for this exact #115 TWAP-order signing path; the captured ELF is parsed as data,
never launched as a process.

Reproduce from the repository root:

```sh
python3 tools/twap_order_signing_writer_115.py
python3 tools/twap_order_signing_writer_115.py --self-test
python3 tools/twap_order_signing_preimage_115.py --verify
rustup run 1.95.0 cargo test --offline --locked --manifest-path src/node115-twap-action-wire/Cargo.toml
sha256sum -c research/work-items/RE-005-node115-twap-order-signing-writer/MANIFEST.sha256
```

The static verifier reads the captured ELF as data. The preimage verifier runs
only the original instruction bytes inside the isolated offline interpreter.

Observed validation: `make verify` passed (32 imported files; 4,976 packet
manifests / 35,194 entries), `make catalogue-check` passed after regenerating
the top-level progress inventory, and `make doctor` reported
`analysis_ready=true`, `exact_rebuild_ready=false`. The static verifier's
self-test passed 1 positive and rejected 7 mutated anchors. The offline
preimage verifier passed all 3 vectors; the TWAP action-wire Rust tests passed
4/4. The full `make test` suite was not run because it includes captured-code
emulation beyond the specifically authorized TWAP-order path.
