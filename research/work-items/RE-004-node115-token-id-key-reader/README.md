# RE-004 #3908 TokenId JSON map-key reader (0x2925850)

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

- The registered visitor 0x27abfe0 of the token_id_to_token JSON map
  (RE-001-foundation-spot-token-json) calls 0x2925850 (209 B) once, at
  0x27ac081, to read each key.
- 0x2925850 bumps the reader's remaining depth, reads a string through
  serde_json StrRead::parse_str (GOT call), sets length 16 and calls
  0x26fa2a0 (impl-serde 0.4.0 deserialize_check_len Visitor::visit_str),
  then returns Result<[u8; 16], Error>. Its overflow panic uses the
  Location 0x6440bc0: z_vendor/serde_json/src/read.rs line 570, column 9.

## Source and result

No new source. RE-001-foundation-spot-token-json already builds this
function (its rows.rs: `#[derive(Deserialize)] pub struct TokenId(pub H128)`
with alt_state_decode's H128, and its offline.log reports the key reader as
qualified, 193/209 raw, without registering it). keyreader.py takes the
post-ThinLTO object from that build (codegen units 6) and compares it.

1 window, 209 bytes, 193 raw-equal. Every byte outside the four relocation
fields is equal (byte_progress.compare, relocation qualified). The fields:
GOT parse_str and panic_const_add_overflow, the direct call to 0x26fa2a0
(the build's call goes to alt_state_decode's HexBytes visitor, a stand-in
for the impl-serde visitor), and the panic Location.

Known difference: the build uses serde_json 1.0.154, whose Location is
read.rs line 597; #115 has line 570 (the vendored serde_json 1.0.152 has
`self.index += 1;` at 570:9). The Location bytes are therefore not equal;
only the code window is credited. alt_state_decode pins serde_json
=1.0.154, so a 1.0.152 rebuild needs a separate harness.

## Ownership

serde_json generic code instantiated for a first-party key type; tagged
foundation / vendored-crates like the owner table's crate:serde_json rule.
The TokenId and H128 names follow the earlier packet and remain inferred.

## Replay

From the repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone
and pyelftools. D and O are fresh directories; O must not exist.

    p=research/work-items/RE-004-node115-token-id-key-reader
    v=research/work-items/RE-001-node115-vote-tracker-map-28023d0
    d=research/work-items/RE-001-foundation-spot-token-json
    (cd $p && sha256sum -c MANIFEST.sha256)
    CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path $v/Cargo.toml --target-dir $D
    bash $d/build.sh $O $D 6 a
    python3 $p/keyreader.py --verify --rebuild $O
    python3 tools/run_tests.py --only tests/test_assets_token_id_key_reader_115.py
