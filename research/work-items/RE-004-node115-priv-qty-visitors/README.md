# RE-004 · Sequence readers of the private quantity types (#3908)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which types do the uncovered 182, 192 and 392 byte serde visitors of
the assets lists read, and does one source give all of them?

## Observations

* Each function loads a visitor vtable. The `expecting` method behind it
  spells the type: `i64 for NtliPriv`, `i64 for SziPriv`, `NonZeroU64 for
  PxPriv`, `u64 for NtlPriv`, `u64 for SzPriv` or `u64 for BigNtlPriv`.
* The harness writes one visitor per type. Its `visit_seq` reads one integer
  and one ignored element. The complete bodies of 46 functions (12,842 B) equal
  the rebuilt ones outside relocation fields; 11,861 B are raw-equal.

| Reader | Types | Size | Functions |
|---|---|---:|---:|
| JSON (`serde_json::SeqAccess`) | `NtliPriv`, `SziPriv`, `NtlPriv`, `SzPriv`, `BigNtlPriv` | 182 | 19 |
| JSON | `PxPriv` | 192 | 6 |
| MessagePack (`rmp_serde::SeqAccess`) | `NtliPriv`, `SziPriv` | 392 | 12 |
| MessagePack | `PxPriv` | 392 | 9 |

* `callees.py` lists every call target in `.text` next to the callee of the
  rebuilt body. Each registered label names the same function or the same shape.

* This packet registers 6 of the 46 windows (1,152 B). The other 40 (11,690 B)
  were already credited when it landed: as copies with an open concrete type
  by RE-001-node115-exact-copy-registration, or by the harness-rematch shard.
  Here they only get their type names; their bytes are not counted again.

## Inference and limits

* #115 has up to four visitors with the same type name side by side. Which
  module each belongs to is not visible; `first`, `second` and `third` in
  the harness are our names. One compiled body is compared with all copies of
  a type.
* The harness uses `codegen-units = 64` so that visitors and their callers
  land in different units, as they do in #115. The unit layout of the node is
  not known.
* `Row`, `Kind` and `other_errors` give the shared error constructors more
  than one caller. They are not claims about the node.
* Not reproduced: the 70 byte `PxPriv` error helpers at 0x23bcba0, 0x23bcbf0,
  0x3bd0080 and 0x3bd00d0. Ours are 62 B, because the compiler drops the unused
  result tag.
* No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-004-node115-priv-qty-visitors
export CARGO_TARGET_DIR=$PWD/work/target-priv-qty RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 $p/callees.py $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_assets_priv_qty_visitors_115.py
```

The checker needs pyelftools. No captured program is executed. `offline.log`
holds the output of these commands.
