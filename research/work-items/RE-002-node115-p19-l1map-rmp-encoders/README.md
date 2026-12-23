# RE-002: L1Map rmp-serde encoders, part vendored-crates-p19 (node 115, partial)

- Component: `foundation` (research allocation), and `consensus` for the four vote-tracker maps of shard `g9`. Every window
  is tagged `vendored-crates`, with no first-party credit.
- Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: partial. The functions in `records.json` match outside their relocation fields. The part list still has most of its functions open.

## Question

Which of the `collect_seq` encoders that earlier censuses left open follow from unmodified rmp-serde 1.3.0 and
serde_core 1.0.229, when they are compiled over an `L1Map` (a `VecDeque` of pairs or a `BTreeMap`) with suitable key and
value types? RE-005-node115-wave20-rmp-serde-c-census lists the 1,321 and 1,337 byte shapes as not reproduced.

## Result

Counts from `census.py --verify` (see `offline.log`): 27 windows, 44,553 bytes, 42,459 raw-equal bytes, 2,392 bytes of relocation fields, 20 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 153 same, 1 unregistered.

## Method

- `harness/` holds an independently written `L1Map` and key and value types. Each small crate (`e0` to `g5`, `g7`, `g8`) instantiates one group.
- Build: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, jemalloc, 16 codegen units, `RUSTFLAGS="-C save-temps"`.
- rmp 0.8.15 from `src/node-runtime/vendor` (a `[patch.crates-io]` entry). The build of commit 0716931ec9 used rmp 0.8.14
  from the registry; both builds give all 19 earlier bodies, and only the 0.8.15 build gives the three 603-byte
  `(T0, T1)::serialize` bodies at `0x2289b50`, `0x41bf8e0` and `0x531b8b0` (one shape, three copies).
- `census.py` compares every compiled rmp-serde or serde_core function of at least 200 bytes with every complete, unregistered
  node 115 function of the same length. All bytes outside the compiler relocation fields must be equal.
- Relocation fields stay as the compiler wrote them. No operand value is copied from the target.
- A string operand must have the same bytes in the target. A panic location must have the same file tail, line and column.
- If a callee is registered, its label must name the same library function. The log counts 125 such agreements, one callee
  with no registered label and no contradiction.

## Observations

- In the target the pair header `write_array_len(_, 2)` is inlined with its constant. In the harness this happens only
  where ThinLTO can import that function. Shards with few maps merged `rmp::encode` with B-tree code, and its body was then
  713 bytes instead of 670 and was not imported. Shards of about 14 maps avoid this.
- In the 2,304 to 2,336 byte shapes the buffered writer takes the key by pointer. This was reproduced only in shards where
  one key type is used both by parents with `serde(flatten)` and by parents without it.
- `0x529ae80` writes a one-byte enum as `Enabled` or `Disabled`. Both strings were checked in the target.
- `0x52aa060` writes its value through `serialize_newtype_struct` with the name `SideMap` (7 bytes, checked in the target).
  The out-of-line body `0x52fc590` writes a two-element array and calls the registered fee-state serializer
  `0x548e850` (fields `b` and `s`, each skipped when zero) twice. The harness models this as
  `SideMap(pub [Bs; 2])`. The derived wrapper is inlined into the encoder only when its shard holds 14 maps; in a 12-map
  scratch build (not logged here) it stayed a separate call.
- In `0x5276f10`, `0x52b4d30` and `0x52b6560` the value sits 0x20 or 0x40 bytes into each element and the key is
  written through the same GOT slot as the 20-byte address key. The GOT target is a relocation field, so the code fixes
  only the key size: 32-byte and 64-byte hex keys with a nine-word value reproduce the bodies.

- Shard `g9` compiles `L1Map<(), V>` and `L1Map<Hash, V>` where `V` copies the vote-tracker value types of
  RE-008-node115-consensus-identity-batch-31: `ValueState { vks, hvs }` (two maps of 32 bytes each) and
  `UniqueKeyState { qst, vts }` with `QuorumStatus<()>`. Four of its encoders match: `0x2207030` and `0x224c300`
  (key `()`, 64-byte value, calling the registered `ValueState` writers `0x289c9f0` and `0x289dea0`), `0x220afb0`
  (key `()`, 40-byte value, calling the registered `UniqueKeyState` writer `0x28a5430`) and `0x222e1f0` (key `Hash`).
  The element sizes and the callee are what the code fixes; the key and value names inside the stand-in maps are ours.
- The second copies of these encoders, `0x5298980` (1,572 B), `0x529b7a0` and `0x5291bd0` (1,556 B) and `0x529a5d0`
  (1,631 B), are not reproduced. Unlike the `g9` bodies they inline the byte-buffer flush of
  `Tuple::serialize_element` for the value. A lead only, from a scratch build that is not logged here: the batch-31 harness
  with rmp 0.8.15 gave a body for `0x5298980` that differed in the order of the config loads around the buffer
  allocation of the unknown-length path.

## Inferences and unknowns

- Key and value names in the harness are stand-ins. The code fixes sizes, offsets, strings and how values are passed, not the names.
- Several windows share one compiled body although their callees differ in the target, because the body does not
  depend on the callee. `records.json` lists every destination.
- Callee bodies are not claimed here. The harness versions of `write_array_len`, `write_uint`, `write_str` and the
  B-tree iterator have other lengths than the target functions.

## Reproduce

`serde` 1.0.229 is yanked, so keep the committed `Cargo.lock`. The log was made with these two variables exported:

    export CARGO_TARGET_DIR=$TMPDIR/pk RUSTFLAGS="-C save-temps"
    P=research/work-items/RE-002-node115-p19-l1map-rmp-encoders
    cargo +1.95.0 build --locked --release --target x86_64-unknown-linux-gnu --manifest-path $P/harness/Cargo.toml
    python3 $P/census.py --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
    python3 $P/census.py --verify
    python3 -m unittest tests.test_p19_l1map_rmp_encoders_115

`objects.py` is the relocatable-object reader written by the rust-core workers of this project.

## Next

The four second copies named above: the `g9` shard with rmp 0.8.15 still gives the shorter bodies, so find what
makes the target inline the value flush and keep the config loads after the allocation call. Slices of enums (`0x5298230`), nested maps (`0x52866d0`) and the 638-byte sequence writer `0x52af290`, which
differs from the closest harness body only in register allocation around a packed config load.
