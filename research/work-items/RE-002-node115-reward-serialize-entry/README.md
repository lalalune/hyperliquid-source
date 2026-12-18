# RE-002 node #115 reward `SerializeMap::serialize_entry` probe

- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Extent**: `0x25b4b40..0x25b4bf1`, 177 bytes; target body SHA-256 `a7b1d93691c8ae4d52680379aa4bdb0344339d2c10d918b840cf6b1478a60acb`.
- **Scope**: static analysis and independently authored/public-crate offline Rust rebuilds only. The node was not executed. No networking, signing, keys, registry change, generated-file change, or completion-gate credit.
- **Claim status**: reusable negative same-extent evidence and resolved static metadata. The inferred specialization is **not** exact-body-validated.

## Question and result

The live registry entry `node115-i3929-hse3-25b4b40` was an unmatched `serde_core` same-extent candidate. This probe tests whether the `reward` caller's additional value-reference layer, combined with Serde JSON's `raw_value` feature, resolves that mismatch.

The inferred, not proven, specialization is:

```text
SerializeMap::serialize_entry<
    str,
    &Option<Vec<Vec<ruint::Uint<128, 2>>>>
>
```

`alloy_primitives::U128` is the public alias for `ruint::Uint<128, 2>`; the harness uses `ruint` directly.

Enabling `raw_value` produces a 177-byte direct-value body, unlike the shorter exploratory default-feature build. However, neither direct control is an exact match. The explicit extra-reference controls are 180 bytes and move the dereference before the colon write, so they cannot be compared as same-extent bodies.

| Control | Bytes | Raw equal | Equal outside ten 4-byte relocation fields | Non-relocation mismatches | Result |
| --- | ---: | ---: | ---: | --- | --- |
| Registered wave-3 relocatable-object body | 177 | 138/177 | 135/137 | `[115, 116]` | Unmatched |
| `serde_json 1.0.154`, direct | 177 | 138/177 | 135/137 | `[115, 116]` | Unmatched |
| `serde_json 1.0.157`, direct | 177 | 138/177 | 135/137 | `[115, 116]` | Unmatched |
| `serde_json 1.0.154`, explicit extra reference | 180 | Not same-extent | Not same-extent | Complete body retained | Unmatched |
| `serde_json 1.0.157`, explicit extra reference | 180 | Not same-extent | Not same-extent | Complete body retained | Unmatched |

At offsets `115..117`, the target is `48 8b 3b` (`mov rdi, [rbx]`); each direct candidate is `48 89 df` (`mov rdi, rbx`). These bytes were not patched. The explicit-reference candidate instead uses different register allocation and an earlier `mov r14, [r14]`, accounting for its different extent. The complete raw mismatch offsets, body bytes, and hashes are in `comparison.json` and `bodies/`.

The extra reference remains supported as a callsite observation, but this particular generic instantiation does not reproduce the target body. The value type and parent `None`-skipping behavior remain inferred; no behavioral equivalence is claimed.

## Static chain and value evidence

- Unique direct target edge tested here: wrapper tail jump at `0x2338954` to `0x25b4b40`.
- Wrapper `0x2338940..0x2338977` is registered as `SerializeStruct::serialize_field`; its key bytes at `0x5eac40` are `reward`.
- Parent call at `0x22e0ac0` targets `0x2338940`. The bounded parent disassembly shows the field pointer advanced by `0x60`, stored on the stack, and passed by address.
- Target value tail destination is `0x2666ed0..0x2666fdb`, 267 bytes, SHA-256 `5f9cc6eeba64f6b57e04be62e96af63f7a10af03df0db725e40e82dfae66c4d4`.
- Static inspection of that body shows `None` serialized as `null` and contiguous 24-byte elements; its cleanup reaches the registered drop body for `Vec<Vec<ruint::Uint<128, 2>>>`. This supports, but does not exact-body-validate, the inferred value type.

See `target-disassembly.txt` for all bounded target-side windows and `candidate-disassembly.txt` for both forms from both offline builds.

## Relocations and panic metadata

All ten target relocation fields were decoded directly from the authenticated bytes. `replay.py` asserts every destination and resolves the two GOT entries through `.rela.dyn`.

| Body offset | Destination | Resolved meaning |
| ---: | ---: | --- |
| 43 | `0x5f1454` | Comma literal |
| 56 | `0x22f2f70` | `std::io::Write::write_all` |
| 80 | `0x25bf160` | `serde_json::ser::format_escaped_str` |
| 92 | `0x5f1455` | Colon literal |
| 105 | `0x22f2f70` | `std::io::Write::write_all` |
| 130 | `0x2666ed0` | Inferred optional reward value serializer |
| 148 | GOT `0x64e13c8` → `0x5c54780` | `serde_json::Error::io` |
| 155 | `0x5f2167` | `internal error: entered unreachable code` |
| 162 | `0x6433b98` | Relocated panic `Location` |
| 173 | GOT `0x64df730` → `0x1680e60` | `core::panicking::panic` |

The `Location` at `0x6433b98` decodes to `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs:641:42` (59-byte path, line 641, column 42). This is static metadata, not evidence of execution.

## Offline source controls

The harness uses rustc 1.95.0, `serde 1.0.230`, `ruint 1.21.1`, ThinLTO, opt-level 3, overflow checks, and 16 codegen units. `serde_json` is pinned separately to `1.0.154` and `1.0.157`, each with `raw_value`. Both builds use `--offline --locked`; exact output is in `offline.log` and lockfiles are committed.

`BoundedWriter` is reproduced with attribution from MIT-licensed `jsonrpsee-core 0.26.1`, `src/server/method_response.rs`; the harness source notes this provenance. All generic wrappers and shims are independently authored.

## Replay and corruption controls

From the repository root in the Linux environment:

```sh
CARGO_NET_OFFLINE=true python3 research/work-items/RE-002-node115-reward-serialize-entry/replay.py
sha256sum -c research/work-items/RE-002-node115-reward-serialize-entry/MANIFEST.sha256
```

The default replay authenticates the target, rebuilds both controls in a temporary directory, extracts each body through its concrete apply shim, verifies every committed body and JSON record, decodes all relocation and panic metadata, and checks both direct branch edges. It never executes the node.

Two negative controls use the registered 177-byte object body:

- Flipping non-relocation offset 114 reduces raw equality from 138 to 137 and non-relocation equality from 135 to 134; the result remains unqualified.
- Flipping relocation offset 43 leaves non-relocation equality at 135 and does not incorrectly grant qualification; the baseline and control both remain unqualified.

`replay.py --write` regenerates the bodies, JSON, and offline build log from the same static/offline procedure. No generated registry or progress file is touched.

## Limits

- No exact-body or relocation-qualified match was found. The existing registry entry must remain unmatched.
- Relocation destinations identify static callees/data; they do not prove generic type identity or runtime behavior.
- The short generic body could be shared by other instantiations. The inferred type is explicitly not exact-body-validated.
- This packet makes no whole-node build, binary-equivalence, behavioral-execution, or milestone-completion claim.
