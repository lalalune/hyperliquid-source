# RE-001: node 115 MessagePack result drop glue that passes the io::Error address (#3906)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in [census.json](census.json).

## Question

0x3013710 (414 B) and 0x3016a30 (449 B) have the same mnemonics as the registered
`drop_in_place<Result<SeqMap<User, PerpUserState>, rmp_serde::decode::Error>>` at 0x48605c0 and its `Vec` sibling
at 0x4863550 (RE-001-node115-foundation-p07-seqmap-rmp-readers), except one instruction: on the I/O error arm #115
adds 16 to the incoming pointer and tail-jumps to `drop_in_place::<std::io::Error>` (pointer ABI), while the
compiled 0x48605c0 loads the field (`mov rdi, [rdi+0x10]`, promoted argument). RE-007-risk-spot-result shows the
same pointer form for the neighbouring spot result and explains it by the destructor address being taken in the
caller unit.

## Method

- The harness is the p07 harness copied unchanged except one line of `harness/l/src/exch.rs`: `SeqMap::deserialize`
  takes the address of `drop_in_place::<std::io::Error>` (into `black_box`). That puts an address-taken use into the
  codegen unit of every caller of a SeqMap reader, so LLVM keeps the pointer argument there. The change is a build
  device to reach the pointer ABI, not a claim about the node source.
- `census.py` (the p07 census, own prefix and shard in `plan.json`) compares post-ThinLTO functions with every
  uncovered complete FDE and checks every masked field (callees, data, imports) before it selects a window.

## Observations

- 19 windows, 5,974 bytes equal outside relocation fields, 5,282 bytes raw-equal, 19 distinct bodies; 2 candidates
  failed the operand or attribution check and are not registered.
- All 19 are `drop_in_place` of a `Result<_, rmp_serde::decode::Error>` in 0x3002060..0x3021340 and use the pointer
  form; they include 0x3013710 (`SeqMap<User, PerpUserState>`) and 0x3016a30 / 0x3015da0 (`SeqMap<User, Vec<_>>`).

## Inference and limits

- Type names are those of the p07 layout model; the census checks layout, callees and data, not the names.
- Relocation fields are masked and no linked image is claimed.
- The windows are compiler-generated drop glue tagged `rust-core`. `foundation` is the research allocation, not
  first-party credit. No gate changes.

## Reproduce

```sh
p=research/work-items/RE-001-node115-p06-seqmap-ioe-ptr
(cd $p/harness && CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --target-dir ../../../../work/p06-sqioe)
python3 $p/census.py --packet $p --verify --rebuild work/p06-sqioe/release/deps
python3 tools/run_tests.py --only test_node115_p06_seqmap_ioe_ptr.py
```

## Registration after rebase (2026-12-22)

While this packet waited for a green main, other entries registered 2 of its census windows. The shard keeps the other 17 windows (5,398 bytes); the census and saved bodies are unchanged, so the left-out windows still recheck here but are not credited to this packet.

- 0x301ffc0 (288 B): already registered by `node115-settled-result-width-301ffc0` (exchange-settled-result-width), left to that entry.
- 0x30205c0 (288 B): already registered by `node115-settled-result-width-30205c0` (exchange-settled-result-width), left to that entry.
