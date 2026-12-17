# RE-001 · #3917 · Arbitrum contract-address registry 0x154d390, its two conversion folds, both collects and the EvmChain Display (relocation-qualified)

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x154d390..0x154e96a (5,594 B, one complete .eh_frame FDE) was the largest unregistered bridge FDE in
the [RE-011 bridge closure](../RE-011-node115-bridge-closure/) list. Its embedded Arbitrum addresses
were already described in [bridge-contracts-and-state-layout-115](../bridge-contracts-and-state-layout-115/).
This packet rebuilds that function body and the two conversion folds it reaches through its `collect`:
0x155c8d0 (386 B, per chain) and 0x155cd10 (439 B, per entry; the row builder named in
[node115-shortstring-intern](../../../src/node115-shortstring-intern/README.md)).

## Observations

- [probe/](probe/) is a Rust 1.95.0 model (opt-level 3, overflow checks, ThinLTO, 16 codegen units,
  jemalloc, cdylib). Its `contract_addresses` section is 5,594 B with 90 RELA fields (360 B) and
  **0 differing bytes outside those fields** (relocation-qualified).
- The same probe build also gives `Map<IntoIter<EvmChain, ..>, _>::fold` (386 B, 6 RELA fields) and
  `Map<IntoIter<&str, &str>, _>::fold` (439 B, 12 RELA fields) with 0 differing bytes outside their
  fields against 0x155c8d0 and 0x155cd10.
- [verify.py](verify.py) reads the destination the target encodes in each field and checks it against a
  constraint that does not come from that field. Results per field are in [records.json](records.json):
  - 22 direct calls: 14 distinct targets, each an .eh_frame FDE start (`_Unwind_Resume` is its PLT
    stub). Every v0-demangled probe callee maps to one target and no two callees share one.
  - 32 GOTPCREL fields: the slot is in .got and is either the GLOB_DAT import of the same name
    (`memcmp`) or a RELATIVE entry to an FDE start (`format_inner` 0x141e3a0, `file_exists` 0x1500d20,
    chain `Display` 0x1603620, `Once::call` 0x5c87d50, `unwrap_failed` 0x1680c10/0x1680c30,
    `panic_in_cleanup` 0x1680cab, `sdallocx` 0x635de30) or to .data (the lazy config 0x64f06c0).
  - 36 PC32 fields: 14 .rodata literals equal byte for byte at the destination (the four keys, four
    42-byte checksummed addresses, the `called Result::unwrap()` message, the `{}/contract_addresses/{}.json`
    template at 0x432652); 10 std Locations equal in file, line and column (btree navigate.rs 600:48 and
    198:39, map.rs 306:46, once.rs 219:20); 2 Locations in `base/src/cid.rs` (39:57 and 39:73); 4 vtable
    references whose non-relocated words equal the probe vtable; the `String` `Display` function
    pointer 0x15433a0 (an FDE start); and 5 references to one 24-byte lazy static at 0x64f01c0
    (data at +0, `Once` state at +0x18).
- In the row fold, the key and parse calls go through GOT slots 0x64dff40 and 0x64e0b88, which hold
  RELATIVE entries to 0x1546aa0 (the name-to-key function) and 0x150d640 (the 20-byte parser); the
  parse result is unwrapped at base/src/cid.rs 28:73.
- Key enum: `Display` 0x1603620 jumps through a table at 0x46a0bc to 11 names: Localhost, Mainnet,
  Arbitrum, ArbitrumTestnet, Optimism, Base, HlUnitTest, HlLocal, HlSandbox, HlTestnet, HlMainnet.
  The registry inserts keys 2 and 3 and the overlay loop runs `0..=10`.
- That `Display` (0x1603620..0x160371d, 253 B, one FDE) is rebuilt too: in [probe/ext/lib.rs](probe/ext/lib.rs)
  `EvmChain` derives `strum::Display`, which writes `f.pad("Name")` per variant. The build gives 253 B
  with 23 RELA fields and 0 non-relocation differences. The jump-table field resolves all 11 target
  entries to the same arm offsets as the probe (`jump-table-equal:11`). The 11 name literals are
  equal, and the 11 tail calls go through GOT slot 0x64df720, whose RELATIVE entry is 0x167fa70
  (`Formatter::pad`).
- Negative control [control/probe.rs](control/probe.rs) differs from the probe only in writing
  `if let Some(old) = res.insert(..)` without first binding `old`. It compiles to 5,612 B with 91
  fields and 118 non-relocation differences starting at 0x154e88c (one more landing pad that drops
  the parsed map).
- Collects 0x1533700..0x15339f8 (760 B, per chain) and 0x1533a00..0x1533d31 (817 B, per row), one
  FDE each: the [lto/](lto/) crate is [lto/lib.rs](lto/lib.rs), which includes the same
  [probe/probe.rs](probe/probe.rs) and adds 40 `fill_N` functions to the root module. It is built as
  an rlib linked into a small bin with cross-crate thin LTO at 4 codegen units. Its post-LTO objects hold
  `BTreeMap<EvmChain, BTreeMap<Cid, H160>> as FromIterator>::from_iter` at 760 B (20 RELA fields) and
  `BTreeMap<Cid, H160> as FromIterator>::from_iter` at 817 B (17 RELA fields), each with 0
  non-relocation differences. All destinations pass the checks above. Each calls its stable sort as
  a GOTPCREL call: slot 0x64e0e90 holds RELATIVE 0x152dd30 and slot 0x64e0e78 holds 0x152d9b0
  (`driftsort_main` for each element type). They call the folds rebuilt above (0x155c8d0 and 0x155cd10).
  The cdylib build of the same source (the `probe` build) does not reproduce them: there the bodies
  are 478 B with 642 and 466 B with 717 non-relocation differences (`control` in records.json).
- Attribution: the two collect windows are alloc `BTreeMap` `FromIterator` instances (collect, sort and
  bulk build, with no first-party logic beyond the call to the fold), so they are registered with
  `dependency: rust-alloc` and count in node #115 totals, not as first-party bridge code. The
  registry function and the two folds (which inline the first-party closures) stay first-party.
- [offline.log](offline.log) has the commands and outputs.

## Inferences

- Shape (names are labels): build a `BTreeMap<EvmChain, BTreeMap<&str, &str>>` with block-expression
  inner maps (Arbitrum: Usdc2Mainnet, Bridge2Mainnet; ArbitrumTestnet: Bridge2Testnet, Usdc2Testnet),
  convert it with one `collect` (0x1533700) into `BTreeMap<EvmChain, BTreeMap<Cid, H160>>` (`Cid` is a
  16-byte key compared as `u128`, value 20 bytes). Then for every chain format
  `{dir}/contract_addresses/{chain}.json`, where `dir` is a `String` at +0x30 of a lazy static; if
  `file_exists` (0x1500d20, it calls `metadata` and tests `S_IFREG`), `read_json` (0x1503330, track_caller
  at cid.rs:39:57) `.unwrap()` (39:73), insert a clone, and walk the replaced map, looking each key up
  in the parsed map with no other effect. Returns `Ok` with a one-byte tag.
- Each branch after `file_exists` forces the lazy static at 0x64f01c0 and does not read its value.
  572 instructions in .text load its `Once` state word at 0x64f01d8 (count in offline.log). A logging macro whose body is compiled out is
  one explanation; the probe uses `LazyLock::force`.
- The error type of `read_json` is pointer-sized with drop through `**ptr` (anyhow-like). The probe
  uses `anyhow::Error` there and `u8` as the outer error type; any outer error whose `Ok` tag is
  written as one byte fits.

## Unknowns and limits

- The field destinations are read from the target and checked, not derived independently from
  symbols, so the window is registered as relocation-qualified, not raw-equal.
- Likely cause of the GOT call (not tested beyond these builds): in an rlib the sort instance keeps
  external linkage, so the call goes through the GOT. That the registry code sits in an rlib (a workspace
  crate) linked into hl-node with thin LTO is an inference from this GOT call, not established.
  The registry function and its folds come from the cdylib build at 16 codegen units, and the two
  collects come from the rlib build at 4. So each build shows only that some partition gives that body.
- The `fill_N` functions are not node code. They only change how codegen units merge (likely: with them, the
  alloc btree-map and vec-collect instances share a unit apart from the registry function). Which
  real neighbours produce that split in hl-node is not known. The read_json monomorph and the
  other callees are not rebuilt here. The exact source
  spelling, the outer error type and what the 0x64f01c0 lazy holds are not established.
- The LSDA is not compared byte for byte, though the probe was tuned until its landing pads matched.
- No gate change. The bridge identity gate stays false.

## Replay

```sh
p=research/work-items/RE-001-i3917-bridge-arbitrum-contract-registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -m unittest tests.test_bridge_i3917_arbitrum_contract_registry_115 -v
```
