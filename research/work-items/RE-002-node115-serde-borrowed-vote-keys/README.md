# RE-002 · Borrowed MessagePack keys of two vote records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rust 1.95.0 emits two `serde_core::de::Visitor::visit_borrowed_bytes`
functions for the [vote tracker reader harness](../RE-008-alt-vote-trackers/).
The two complete compiler sections account for six separate FDEs and
465 raw bytes. All bytes agree with #115. These methods have zero ELF
relocations and received no patches or masks.

| Keys | Existing next_key caller | Target of call at +803 | Raw equal |
| --- | --- | --- | ---: |
| qst, vts | `0x18b60f0` | `0x17fbc80` | 70 / 70 |
| qst, vts | `0x303fec0` | `0x2f801b0` | 70 / 70 |
| qst, vts | `0x488b6a0` | `0x47d2ff0` | 70 / 70 |
| name, hsc, i | `0x18b42c0` | `0x17fbe30` | 85 / 85 |
| name, hsc, i | `0x3038d70` | `0x2f80070` | 85 / 85 |
| name, hsc, i | `0x48810e0` | `0x47d2f00` | 85 / 85 |

## Evidence

The 70-byte method distinguishes the two fields of `UniqueKeyState`.
The 85-byte method distinguishes the three fields of `VoteTrackerInner`.
The [rebuild](rebuild.py) selects the symbols and confirms the relationship
in the compiler object before decoding the node call destinations. The
corresponding 1,952-byte and 2,003-byte `next_key` functions reproduce the
existing caller archive. Each compiler operand at +804 names its own
borrowed visitor. Each node operand points to the stated complete FDE.
The set reached by these calls is exactly the set of raw matches across
all same-length .text FDEs. The callers remain uncredited witnesses here.

The [report](comparison.json) covers each destination separately. The
verifier changes one bit at each of 465 positions, shifts six starts in
both directions and alters all six caller operands as negative controls.
The [Rust tests](keys.rs) exercise binary keys, empty and malformed keys,
duplicate keys, missing fields, invalid UTF-8, and every proper prefix of
two valid payloads. Both independent builds pass. This identifies the
specialized methods only. It leaves the generic payload identities, full
reader graph and whole ELF identity open.

## Reproduction

Use a Linux x86-64 environment with Rust 1.95.0 and the crates in the
existing harness lockfile cached locally. The node is never executed.
Only the Rust tests and static comparisons run. See the [offline log](offline.log).

```sh
set -e
p=research/work-items/RE-002-node115-serde-borrowed-vote-keys
v=research/work-items/RE-008-alt-vote-trackers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2
do
  root=$(mktemp -d)
  cp -a "$v/harness" "$root/"
  export CARGO_BUILD_JOBS=2
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --target-dir "$root/build" --manifest-path "$root/harness/Cargo.toml"
  python3 -B "$p/rebuild.py" --objects "$root/build/x86_64-unknown-linux-gnu/release/deps"
  mkdir -p "$root/harness/l/tests"
  cp "$p/keys.rs" "$root/harness/l/tests/"
  cargo +1.95.0 test --offline --locked -p alt_state_decode --test keys \
    --target-dir "$root/tests" --manifest-path "$root/harness/Cargo.toml"
done
```
