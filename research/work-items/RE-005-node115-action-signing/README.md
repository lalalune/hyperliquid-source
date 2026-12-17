# RE-005 · Node #115 action signing, recovery and replay

The component is `action-wire`, with the signing integration in `src/hl-node`.
The sole input is Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This work uses local changes on `043140db1f03cf49f10d462436a5f385ad28abb3`.
All addresses below are original ELF virtual addresses.

## Questions and observations

**Which record reaches recovery?** The standalone dispatcher `0x36c2050`
uses 92 rel32 entries at `0x79a9f0`. Seventy go directly to the Agent
path at `0x36c2085`. Index 81 compares the nonce at action +0x98 against
suffix +0x10 before joining this path. Index 52 calls through `0x64e8d80`
to `0x3d38530`. The other 20 have corresponding typed payload arms in
`0x36c3180` at table `0x79b120`. Its other 72 arms converge on the L1
payload route through `0x3703e90`. [routes.tsv](routes.tsv) binds both arm
addresses per index. [agent-asset.tsv](agent-asset.tsv) shows the nonce
exception, including a successful payload route on mismatched nonces.

**What was missing from SendToEvmWithData?** The earlier
[wrapper inventory](../action-wire-signing-digest-115/layouts.tsv) retained
two failed probes. Both received an invalid all-zero bytes object. In
`0x240eef0`, the key at `0x5ed62e` is addressEncoding, selected by the byte
at +0xb4 through `0x2458ea0`. The object at +0x60 is the separate data
field, key `0x45a158`, passed at `0x240f20b` to `0x24580c0`. Its first
word is a vtable. A synthetic borrowed slice with table `0x6403fc0`,
pointer, length and zero tail gives a clone at `0x161bd20` and release
at `0x161bce0`. The two formerly failing paths now produce digests.
This establishes one valid layout for the probe. Runtime ownership
of the original bytes remains unknown.

| Input | Standalone | Multisig payload |
| --- | --- | --- |
| Wrapper | 0x4434d70 | 0x4433f90 |
| Hash body | 0x44396b0 | 0x4428520 |
| Type builder | 0x443a170 | 0x44290c0 |
| Address encoding and chain offsets | +0xb4, +0xb5 | +0xdc, +0xdd |
| Destination chain u32 | +0xb0 | +0xd8 |
| Nonce, gas, bytes, signature chain ID | +0xa8, +0xa0, +0x60, +0x80 | same |
| Two added addresses | absent | +0xb0, +0xc4 |

The transformed inputs absorbed by the sponge are in [types.tsv](types.tsv).
The Rust encoders keep field order, selectors and optional fields explicit.
For example, an absent ApproveAgent name is nil on the wire and the empty
string in the digest. Binary data and lowercase prefixed hex use independent
serializer flags at +0xa and +0xb for human-readable and map mode.
[actions.tsv](actions.tsv) holds 100 serialized bodies and 200 paired digests.
Lengths in [lengths.tsv](lengths.tsv) cover bin8, bin16, bin32 and prefixed
hex transitions into str8, str16 and str32. The hashes there cover the entire
serialized record. Earlier short-buffer experiments failed for large data.
The retained probe uses disjoint heap regions and a two-million step bound.

**What is signed for ordinary and nested actions?** The direct route
`0x36aadf0` uses `0x36aa9a0`, then `0x46e1cb0`. The inner Keccak input
is the named MessagePack body followed by big-endian nonce, a vault
discriminant and possible address, then an optional zero marker and
big-endian expiry. The domain is Exchange, version 1, chain ID 1337,
zero contract. Selector 3 supplies source a and the other three supply b.
For the L1 payload `0x421bb70`, the body is an array of the two fixed-width
hex addresses and the named action. The outer `0x3c267e0` uses `0x3c27530`
to encode a map of signatureChainId, signatures and payload. Each 72-byte
native signature record contributes the minimal hex r and s and unsigned v.
The payload contains multiSigUser, outerSigner and action. The same suffix
is added before Keccak. The hash, nonce, chain and little-endian U256 feed
`0x46e2460 -> 0x3bcae80` under HyperliquidSignTransaction. See [noop.tsv](noop.tsv),
[l1-payload.tsv](l1-payload.tsv), [multisig.tsv](multisig.tsv) and
[envelope.tsv](envelope.tsv). No private keys or chain actions are involved.

**How are errors ordered?** [admission.tsv](admission.tsv) records the
returned u16 for 20 actions × two routes × 17 combinations. Case bits 1,
2, 4 and 8 respectively mismatch chain, supply vault, mismatch time/nonce
and supply expiry. They fail in this order with tags 0x93, 0x15, 0x60 and
0x90, with no recovery call. Case 16 forces a recovery failure, tag 0x7e.
On success the dispatcher returns 0x1a2 and the 20 recovered bytes. The
model checks both the forwarded signature pointer and the full digest at
the recovery boundary `0x64e0ad8 -> 0x1536a90`. This boundary is a stub in
the dispatcher probe. The actual Rust wrapper reverses the native scalars
and maps v before asking the curve for the uncompressed public key.
[recovery.py](recovery.py) independently computes three addresses using the
public compact example from secp256k1 0.29.0. Its digest-one control is
checked before varying the digest. The node integration uses the sibling
consensus verification provider in the shared checkout.

## Nonce and expiry order

[expiry.py](expiry.py) follows two post-eligibility paths in full FDEs
`0x54848e0..0x548519f` and `0x54851a0..0x5485a5f`. The second path is
offset by 0x8c0. Entry for the first probe is `0x5484b6b`, after the
earlier account checks. It supplies a prepared stack with the distinct
20-byte ring key and signer taken from input +0x2b and +3. Attempts at
state +0xb40 or +0x16b0 increment with saturation before lookup. Slot
`0x64e7ee8` returns the selected ring. Slot `0x64e7ef0` runs the #115
wrapper `0x4228310`, including `0x4228080` and the insertion path, using
the signer to select the window, nonce at +0x148 and no pending set. A
nonce error exits immediately. Success increments the adjacent counter
even if expiry subsequently rejects the action.

When the option at +0 is present, the u64 at +8 is compared with the
millisecond clock derived from state +0x60. Equality takes the ordinary
branch at `0x5484e05` or `0x54856c5`. Earlier expiry applies weight times
five with saturation, adds that to usage +8 with saturation, stores the
12-byte clock at usage +0x30, and returns tag 0xd0 with outer byte 0x0f.
The ring change remains visible. [expiry.tsv](expiry.tsv) records 20 cases.
0x1a2 there denotes reaching the ordinary branch, whose downstream result
is outside the probe. Lookup and the three usage-table helpers are modeled
with existing rows. No claim is made about the missing-row allocator or
the full surrounding 2,239-byte functions.

The weight slot `0x64e4f20 -> 0x36c5a80` selects a 92-entry table at
`0x79b6e0`. Four actions use max(1, count), the reference-oracle action
uses one plus the saturated sum of two lengths divided by 20, and MultiSig
uses `0x3d38680` to multiply the inner weight by max(1, signature count).
The other special arm is `0x37bdec0` for Hip3Deploy. Its byte selector
has 18 arms in the corresponding serializer `0x28c5160` at `0x5fbecc`.
Tag 17 uses another niche dispatch at `0x79c3d4`. [weights.tsv](weights.tsv)
covers all 92 entries and 76 more count, selector and overflow cases.
Saturated counts are arithmetic probes, without allocating oversized lists.

## Reproduce

From the repository root on Linux x86-64, use Python 3.14 and Rust 1.95.0.
The scripts use the existing offline Python instruction models against the
authenticated ELF. No captured executable is launched. The signing model
supplies allocation, copies and normally the Keccak sponge. It checks four
selected paths again with the target sponge instructions. The CPU cache
value 1 selects the scalar hex implementation. The borrowed serializer has
a preallocated output. New data comes from synthetic records. No network,
signing or runtime secrets are used.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
export CARGO_TARGET_DIR="$PWD/work/action-wire-115/target"
python3 -B research/work-items/RE-005-node115-action-signing/verify.py
python3 -B research/work-items/RE-005-node115-action-signing/expiry.py
python3 -B research/work-items/RE-005-node115-action-signing/display.py
python3 -B research/work-items/RE-005-node115-action-signing/recovery.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test action_signing
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime e2e_phase5_full_closure_runtime_integration -- --exact
```

## Evidence

Change types: non-ui

Test results: The working tree and tools above produced the [offline validation log](validation.txt).
The Rust tests also replay all 2,673 prior digest vectors with their deterministic
inputs and compare 418 error texts and 81 encoded templates. The error
extractor rechecks the original symbolic and instruction models on 12,540
cases. Those observations stop at the formatter calls. Scalar decoding in
Rust is a separate interpretation of the observed slots.

Proof of change: At the base, the engine hashed the Noop preimage for nonce
42, vault 20 copies of 0x22 and expiry 999 with SHA-256, yielding
`4ad088117e98abebe2ce8cb6915815b8a2dd8de9ed01871ea68acda7b7787b01`.
The renamed `NodeEngine::action_connection_id` now produces
`346f0b3992ea4800954886a766f04d4e37b11820f41bbc71ac3815958711ae01`,
matching the inner digest in [noop.tsv](noop.tsv). The former 38 user schemas
now have both missing EVM counterparts and a distinct outer SendMultiSig
schema. The null-vtable controls still halt.

Runtime logs: [Offline model and Rust test output](validation.txt) includes
the pin and exact commands. [templates.tsv](templates.tsv) preserves all
template bytes. [display.py](display.py) verifies the extracted literals
and argument data in the active Rust library. The earlier evidence is unchanged.

## Limits

This is behavioral evidence. There is no new signing-body identity claim.
Ordinary L1 callers must supply one valid named MessagePack action. This
work does not establish general decoding, validation of arbitrary nested
objects, ownership, allocation failures, all referenced formatters, account
membership, quorum, downstream execution or the complete action call graph.
Unknown high tags, truncated templates and wrong argument counts are
rejected by the Rust API as bounded-input safeguards. These are outside the
native valid-input contract. The separate [delay comparison](../RE-010-node115-action-delay-bindings/README.md)
closes three selected windows and retains two unmatched extents. No gate is requested. The next question is
which residual callers can be linked to a complete independent reconstruction
of the generic signing serializer and recovery consumers.
