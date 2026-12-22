# RE-001: node 115 MessagePack L1Map result drops with the io::Error pointer ABI (#3906)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
or in [census.json](census.json).

## Question

Eleven uncompared 271 and 273 byte functions in 0x3017e50..0x30239f0 have the mnemonics of the registered
`Result<L1Map<_, DropVal8<n>>, rmp_serde::decode::Error>` drops of RE-001-i3906-foundation-l1map-drops-wave2
(0x1891a30, 0x1896780) apart from the I/O error arm: #115 adds 16 to the pointer and tail-jumps to
`drop_in_place::<std::io::Error>` (pointer ABI), the wave2 bodies load the field (promoted argument). The row
stride differs too. Can the wave2 templates produce them?

## Method

- `crate/` is the wave2 crate with two added templates, `p_rmp_in_vd` and `p_rmp_in`: the wave2 `t_rmp_in_vd` and
  `t_rmp_in` that also take the address of `drop_in_place::<std::io::Error>` in the same function, so the unit that
  holds the result drop keeps the pointer argument. `run_p06` instantiates them for a zero-size key and
  `DropVal8<n>` / `DropVal4<n>` values, n = 1..24; `bin` calls it after `run_all`. The address-take is a build
  device to reach the pointer ABI, not a claim about the node source.
- `census.py` (the census of RE-001-node115-foundation-p07-seqmap-rmp-readers, own `plan.json`) compares every
  post-ThinLTO function with every uncovered complete FDE and checks each masked field before it selects a window.

## Observations

- 18 windows, 4,971 bytes equal outside relocation fields, 4,515 bytes raw-equal, none refused. 0x30134a0 matches
  the same way but was registered first by node115-fees-referrer-map-result-30134a0 and is left to that entry.
- 15 of them are in 0x30051b0..0x30239f0 with the pointer ABI; three (0x2de9ee0, 0x2dee930, 0x2df54f0, 302 bytes)
  come from unchanged wave2 templates and were uncompared until now.
- Value sizes read off the matched templates: 32 to 152 bytes (`DropVal8<4>` to `DropVal8<19>`) with a zero-size
  key, i.e. the row is the value alone.

## Inference and limits

- `DropVal8<n>` is a layout stand-in (n words, destructor with calls); the real key and value types are not
  identified. Relocation fields are masked and no linked image is claimed.
- Compiler-generated drop glue tagged `rust-core`. `foundation` is the research allocation, not first-party
  credit. No gate changes.

## Reproduce

```sh
p=research/work-items/RE-001-node115-p06-l1map-drops-ptr
(cd $p/crate && CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --target-dir ../../../../work/p06-l1dptr)
python3 $p/census.py --packet $p --verify --rebuild work/p06-l1dptr/release/deps
python3 tools/run_tests.py --only test_node115_p06_l1map_drops_ptr.py
```

## Registration after rebase (2026-12-22)

While this packet waited for a green main, other entries registered 8 of its census windows. The shard keeps the other 10 windows (2,745 bytes); the census and saved bodies are unchanged, so the left-out windows still recheck here but are not credited to this packet.

- 0x2de9ee0 (302 B): already registered by `node115-json-map-row48-2de9ee0` (foundation-json-map-row48), left to that entry.
- 0x2dee930 (302 B): already registered by `node115-json-map-row48-2dee930` (foundation-json-map-row48), left to that entry.
- 0x30051b0 (265 B): already registered by `node115-map-drop-table56-30051b0` (foundation-map-drop-table56), left to that entry.
- 0x3014aa0 (265 B): already registered by `node115-map-drop-table56-3014aa0` (foundation-map-drop-table56), left to that entry.
- 0x3020300 (273 B): already registered by `node115-map-drop-strides-3020300` (foundation-map-drop-strides), left to that entry.
- 0x3022260 (273 B): already registered by `node115-map-drop-strides-3022260` (foundation-map-drop-strides), left to that entry.
- 0x3022b20 (273 B): already registered by `node115-map-drop-strides-3022b20` (foundation-map-drop-strides), left to that entry.
- 0x30239f0 (273 B): already registered by `node115-map-drop-strides-30239f0` (foundation-map-drop-strides), left to that entry.
