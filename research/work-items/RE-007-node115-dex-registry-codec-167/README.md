# RE-007 #3920 · Three owned-Vec `ss` field writers

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The target was read statically and was never executed.

## Result

Three previously unregistered, complete 167-byte FDEs match one independently authored
Rust/rmp-serde instantiation. The comparison covers 501 target bytes: 474 bytes are
raw-equal and every one of the nine PC-relative call operands is checked. The registered
component is `dex-registry`; the dependency is `vendored-crates` because the body is an
rmp-serde `SerializeStructVariant::serialize_field` generic instantiated for the HIP-3 record.

| Target | Direct caller and call offset | Key writer | `Some(Hip3StarState)` writer | Vec reserve |
|---|---|---:|---:|---:|
| `0x21f5d30..0x21f5dd7` | `0x2bc2700+0x455` | `0x25e8bf0` | `0x2bc37a0` | `0x231e050` |
| `0x41277b0..0x4127857` | `0x44f6f40+0x444` | `0x41c6610` | `0x449fdd0` | `0x43bd910` |
| `0x526e940..0x526e9e7` | `0x549d760+0x455` | `0x57cf5d0` | `0x549e870` | `0x5963a10` |

Each target has 158 raw-equal bytes. There are 155 bytes outside its three four-byte
relocation fields; three additional equal bytes happen to occur inside those fields.
The common rebuilt body SHA-256 is
`9d4b0ecba9a0b1960e72ad1c3e221d6285cf7074885136c6c692e37b3ecb13df`.
Target hashes and complete relocation rows are in [census.json](census.json).

## Observations and attribution

- The three bodies have identical instructions and internal branches. Their only differing
  fields are direct-call operands at body offsets 44, 102 and 157.
- Each caller passes the static key `ss`, length two, and the optional field at record offset
  `+0x90`. The key literals are at `0x60c3a1`, `0x7d0782` and `0x928e74`.
  [callers.asm](callers.asm) preserves the call-site evidence; [target.asm](target.asm)
  preserves all three complete bodies.
- The helper writes the key only when writer byte `+0x1b` selects named-map mode. Its `None`
  arm appends MessagePack nil (`0xc0`); its `Some` arm calls the concrete `Hip3StarState`
  serializer. The callers omit a `None` field before reaching this helper, while the helper
  itself still implements both option arms.
- The owned `Vec<u8>` writer and the established `L1Map` enum layout are significant.
  `Option<Hip3StarState>` uses the observed `0x8000000000000001` niche. The success result
  niche is `0x8000000000000004`; the key-writer error arm decrements the initial niche to
  `0x8000000000000000` and forwards the error words.

The reconstructed symbol is
`<rmp_serde::encode::Compound<alloc::vec::Vec<u8>, C> as serde_core::ser::SerializeStructVariant>::serialize_field::<core::option::Option<alt_state_decode::encode::Hip3StarState>>`,
for both compact `DefaultConfig` and named `StructMapConfig<DefaultConfig>`. Those two
configurations produce the same body. The census records the compact instantiation.

## Controls and limits

Only the three recorded four-byte PC-relative call operands are masked. No instruction,
internal branch, immediate or other byte is normalized. The verifier also:

- recomputes every target call destination and checks it against the exact per-copy table;
- checks each direct caller operand against the registered helper address;
- rejects corruption of the prologue and all three call opcodes in every copy (12 controls);
- rejects omission of each relocation row in every copy (nine controls);
- requires fresh positive bodies and all three negative source variants with `--rebuild`.

The retained negative source controls do not match any of the three targets:

| Variant | Body size | Result |
|---|---:|---|
| Owned Vec, plain `VecDeque` tables instead of `L1Map` | 164 B | rejected |
| Borrowed `&mut Vec<u8>` writer with `L1Map` | 170 B | rejected |
| `FallibleWriter` with `L1Map` | 290 B | rejected |

Five new behavior tests cover omitted `None`, present-but-empty and populated `ss`, compact
and named wire modes, borrowed/owned byte equality, and writer-error propagation. The seven
pre-existing harness decoder tests also pass. These are serializers, so malformed decoder
input is not applicable; the failure-path test uses a bounded failing writer.

The stand-in record uses integer pairs to keep the probe small. Equal generic code does not
establish the nested map key/value types. Attribution comes from the established DEX callers,
the `ss` key, and the concrete `Hip3StarState` callees listed above. This packet does not claim
the three callees themselves, whole-record identity, production-code completion, or any gate.
`src/dex-registry` is unchanged and all partial gates remain unchanged.

## Reproduction

Rust 1.95.0, offline locked vendored dependencies, ThinLTO, overflow checks, and the existing
64-codegen-unit harness profile. `CARGO_HOME` is empty for tests; no crates.io dependencies
are downloaded.

```sh
p=research/work-items/RE-007-node115-dex-registry-codec-167
export CARGO_TARGET_DIR=$PWD/work/target-dex167
(cd $p/harness && CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked)
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 -B $p/verify.py --rebuild $CARGO_TARGET_DIR/release/deps
```

Maintainer regeneration is `python3 -B $p/verify.py --write $CARGO_TARGET_DIR/release/deps`;
`--register` performs the idempotent registry update after verification. Test and rebuild
output is in [offline.log](offline.log).

## Evidence

- Change types: non-ui
- Proof of change: three new registered windows in `dep-vendored-crates-06.json`.
- Runtime logs: reconstructed Rust tests only in [offline.log](offline.log); no node execution.
