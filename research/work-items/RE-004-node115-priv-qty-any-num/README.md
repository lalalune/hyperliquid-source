# RE-004 · MessagePack number readers of the private quantity types (#3908)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: fifteen uncompared functions of 703, 760 and 896 bytes on the
vendored-crates part lists are rmp-serde 1.3.0 `decode::any_num` bodies,
and six more of 640 and 275 bytes call the `WeiPriv` formatter from an rmp
extension-type path. Which visitors do they serve, and what source gives them?

## Observations

* Each body calls serde_core default visitor methods out of line and one to
  three 69-byte rmp error formatters that
  RE-004-i3908-assets-priv-qty-serde-errors registered and named from their
  `.rodata` templates (`invalid value {} for <Type> when visiting ...`).
  `relabel.py` prints every such call. By formatter:

  | Shape | Bytes | Visitor | Copies |
  |---|---:|---|---|
  | unsigned | 760 | `NtlPriv` | 0x33ee380 0x33ef4f0 0x34513c0 0x3485af0 |
  | unsigned | 760 | `SzPriv` | 0x34574a0 0x345d990 |
  | unsigned | 760 | `BigNtlPriv` | 0x34295d0 |
  | unsigned | 760 | `WeiPriv` | 0x3497d30 |
  | signed | 703 | `NtliPriv` | 0x33f75a0 0x34287c0 0x3430d70 |
  | signed | 703 | `SziPriv` | 0x33e97f0 |
  | non-zero | 896 | `PxPriv` | 0x340b880 0x341f8b0 0x345df60 |

* In every shape the formatter writes a 32-byte `Result` into the frame
  (`sub rsp, 0x30`), and the caller tests its tag byte against 9, the `Ok`
  niche of `Result<u64, rmp_serde::decode::Error>`, before it uses the
  value. So each failing conversion is `Result`-returning code followed by
  `?`, not a `map_err` / `ok_or_else` that writes the error straight into
  the output.
* The harness of RE-004-node115-priv-qty-visitors, unchanged, builds these
  bodies at 708, 640 and 889 bytes (`sub rsp, 0x10` in the first two).
  `offline.log` has that build and its listing.
* This copy of the harness changes four conversions and adds `Share`, nothing else
  (`offline.log` has the diff):

      unsigned visit_i64:  let v = u64::try_from(v).or_else(|_| Err(E::custom(format!(...))))?; Ok($private(v))
      signed visit_u64:    let v = i64::try_from(v).or_else(|_| Err(E::custom(format!(...))))?; Ok($private(v))
      non-zero visit_u64 and the second step of visit_i64:
                           let v = NonZeroU64::new(v).map_or_else(|| Err(E::custom(format!(...))), Ok)?; Ok($private(v))

  The build gives 760, 703 and 896 bytes, equal to all fifteen targets
  outside relocation fields.
* The six other bodies: 0x17bfc70, 0x2f42ab0 and 0x47bb580 (640 bytes) are
  rmp `deserialize_newtype_struct`. Each has one caller, a 17-byte thunk
  (0x269b120, 0x369d2a0, 0x4e36670) that passes the name `Share` (5 bytes)
  and jumps to it. The body compares that name with `_ExtStruct` and otherwise
  passes the 3-byte name `Wei` to the next newtype reader, so it reads a
  newtype `Share(Wei)`. Its extension path calls 0x17f9250, 0x2f7db20 or
  0x47d0320 (275 bytes), which call the `WeiPriv` formatter. With
  `#[derive(Deserialize)] pub struct Share(pub first::Wei);` read through rmp in
  the harness, these are `deserialize_newtype_struct::<Share::__Visitor>` and
  `<&mut ExtDeserializer as Deserializer>::deserialize_any::<WeiPriv::V>`,
  equal outside relocation fields.
* The 46 windows of RE-004-node115-priv-qty-visitors still verify against the
  changed build (`offline.log`), so the change does not contradict that packet.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 21 | 14,325 | 13,867 |
| Total | 21 | 14,325 | 13,867 |
<!-- /table -->

Registered here: the six Share(Wei) readers, 640 B x3 and 275 B x3,
2,745 B with 2,646 raw-equal, as new windows node115-re004-privqty-anynum-*,
component foundation, dependency vendored-crates. The fifteen any_num bodies,
11,580 B with 11,221 raw-equal, were already registered by
RE-008-p15-priv-qty-any-num as node115-vc15-priv-anynum-*, compiled from source
and landed first, so they are not registered again; this packet is an
independent second build of the same bodies. The visitor types are assets
code; the any_num bodies are not first-party credit.

## Inference and limits

* The census picks one harness body per shape, because the compiled bodies of
  one shape are identical. The type in each label comes from the formatters
  the copy calls, not from a separate compiled body per copy.
* The `first::<module>` paths are the harness names. Which node module holds
  each visitor is not known. Relocation fields stay masked; call
  destinations are checked as function starts only.
* `Share` is the name the node passes; what the type holds beyond one `Wei` is
  not visible here. The three 17-byte thunks are registered elsewhere as
  differing-callee copies of a nonce reader; this packet does not change them.
* No gate changes.

## Replay from the repository root

    cd research/work-items/RE-004-node115-priv-qty-any-num/harness
    CARGO_TARGET_DIR=$TMPDIR/t-pq RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 \
        cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu
    cd -; mkdir -p $TMPDIR/o-pq; cp $TMPDIR/t-pq/x86_64-unknown-linux-gnu/release/deps/priv_qty_bin-*.priv_qty*rcgu.o.rcgu.o $TMPDIR/o-pq/
    python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-004-node115-priv-qty-any-num --verify --rebuild $TMPDIR/o-pq
    python3 -B research/work-items/RE-004-node115-priv-qty-any-num/relabel.py --check
    python3 -B -m unittest -v tests/test_assets_priv_qty_any_num_115.py
