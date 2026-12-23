# RE-001: node 115 state-type drop glue with the io::Error pointer ABI (#3906)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in [census.json](census.json).

## Question

Uncompared `Result<_, rmp_serde::decode::Error>` drops in 0x301d720..0x3023d50 have the mnemonics of drops that
RE-001-node115-state-type-drop-glue matched in the 0x189 band (for example 0x1891eb0 against 0x301d8b0), except
the I/O error arm: #115 passes the field address to `drop_in_place::<std::io::Error>` there, the earlier bodies
load the field (promoted argument). Does the same type library give the pointer form?

## Method

- `harness/` is the harness of RE-001-node115-state-type-drop-glue with one added line in `harness/k/src/lib.rs`:
  `keep::<T>()` also takes the address of `drop_in_place::<std::io::Error>`, so each unit that holds the
  address-taken result drops keeps the pointer argument. A build device, not a claim about the node source.
  `build.sh` is that packet build script; the link step fails by design (allocator only declared), after all
  objects are written.
- `census.py` (the census of RE-001-node115-foundation-p07-seqmap-rmp-readers, own `plan.json`, crate
  `state_drop`) compares every post-ThinLTO function with every uncovered complete FDE and checks each masked
  field before it selects a window.

## Observations

- 19 windows, 5,409 bytes equal outside relocation fields, 4,913 bytes raw-equal, none refused.
- 12 are the pointer-form result drops in 0x301d720..0x3023d50 (`UniqueKeyState` results and
  `(key, UniqueKeyState)` pairs, and one `IndexMap<Question, QuestionSpec>` result). The other 7 come from the
  changed unit partition: `Option<(BridgeEpoch, EpochState)>` at 0x3cef770, three `(User, ReferrerState)` drops
  (0x3d5b5c0, 0x3d950f0, 0x4535f30) and three `vec::IntoIter` drops (0x3d61b50, 0x3d64540, 0x3d64bb0, rust-alloc).

## Inference and limits

- Type names are those of the recovered state type library; several types can share one body, and the census
  checks layout, callees and data, not the names. Relocation fields are masked and no linked image is claimed.
- Compiler-generated drop glue tagged `rust-core` or `rust-alloc`. `foundation` is the research allocation, not
  first-party credit. No gate changes.

## Reproduce

```sh
p=research/work-items/RE-001-node115-p06-state-drops-ptr
CARGO_INCREMENTAL=0 sh $p/build.sh work/p06-stptr
python3 $p/census.py --packet $p --verify --rebuild work/p06-stptr/objects
python3 tools/run_tests.py --only test_node115_p06_state_drops_ptr.py
```

## Registration after rebase (2026-12-22)

While this packet waited for a green main, other entries registered 3 of its census windows. The shard keeps the other 16 windows (4,848 bytes); the census and saved bodies are unchanged, so the left-out windows still recheck here but are not credited to this packet.

- 0x3d5b5c0 (187 B): already registered by `node115-referrer-drop-loops-3d5b5c0` (foundation-referrer-drop-loops), left to that entry.
- 0x3d950f0 (187 B): already registered by `node115-referrer-drop-loops-3d950f0` (foundation-referrer-drop-loops), left to that entry.
- 0x4535f30 (187 B): already registered by `node115-referrer-drop-loops-4535f30` (foundation-referrer-drop-loops), left to that entry.
