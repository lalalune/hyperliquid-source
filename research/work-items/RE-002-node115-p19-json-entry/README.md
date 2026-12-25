# RE-002: serde_json map entry writer, part vendored-crates-p19 (node 115, partial)

- Component: `foundation` (research allocation). The window is tagged `vendored-crates`, with no first-party credit.
- Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: partial. One function matches outside its relocation fields; the function this harness was written for does not.

## Question

Does serde_json 1.0.154 give `0x5084ac0` (193 B), `SerializeMap::serialize_entry` for a `str` key and a value that is
written as `null`? Its only reference in the target is the tail jump of the 55-byte `SerializeStruct::serialize_field` at
`0x5670ba0`, which carries the key `aux` (3 bytes, read in the target at `0x92a5cb`). In the ABCI state file, `aux` is the
seventeenth key of the `Locus` record (see `src/node115-abci/src/state/state_file.rs`), and `Exchange<NoopAux>` suggests a
unit value.

## Result

Counts from `census.py --verify` (see `offline.log`): 1 windows, 287 bytes, 259 raw-equal bytes, 28 bytes of relocation fields, 1 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 3 same.

## Method

- `harness/` (MIT) declares a `Locus`-like record with a unit `aux` field and a record of common field types, and writes them
  with `serde_json::to_vec_pretty`, `to_vec` and `to_value`. The field names other than `aux` and all field types are ours.
- Build: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 32 codegen units, `RUSTFLAGS="-C save-temps"`, crates from the
  vendored paths and lockfile of RE-002-i11389-pretty-halfs-entry.
- `census.py` is the census of RE-002-node115-p19-l1map-rmp-encoders: every compiled serde_core or rmp-serde function of at
  least 200 bytes is compared with every complete, unregistered node 115 function of the same length, and every byte outside the
  compiler relocation fields must be equal. Relocation fields keep the compiler values; no operand value comes from the target.

## Observations

- `0x173d890` (287 B) is `serialize_entry` with a `str` key and a `Vec<u64>` value written by compact JSON; it calls the
  registered serde_json `collect_seq` at `0x173d560`.
- `0x5084ac0` is not reproduced: in this harness the `aux` entry is inlined into its caller. In the target the key writer
  `SerializeMap::serialize_key` at `0x510d230` (520 B) is a separate function, so the node has many more `str` key users
  than this harness.

## Inferences and unknowns

- Which record holds the `Vec<u64>` field that `0x173d890` writes is not established; the compiled body fixes only the key and
  value types.
- Callee bodies are not claimed here.

## Reproduce

    export CARGO_TARGET_DIR=$TMPDIR/je RUSTFLAGS="-C save-temps"
    P=research/work-items/RE-002-node115-p19-json-entry
    cargo +1.95.0 build --locked --release --offline --manifest-path $P/harness/Cargo.toml
    python3 $P/census.py --rebuild $CARGO_TARGET_DIR/release/deps
    python3 $P/census.py --verify
    python3 $P/aux_key.py
    python3 -m unittest tests.test_p19_json_entry_115

`offline.log` holds the output. No captured code was run.

## Next

`0x5084ac0`: give the harness enough `str` keyed entries that `serialize_key::<str>` stays out of line.
