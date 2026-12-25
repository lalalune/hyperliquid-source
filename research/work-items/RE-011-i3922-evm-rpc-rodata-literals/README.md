# RE-011 #3922 · evm-rpc: read-only literal sections at PC32 references of the evm-rpc harness builds

Refs #3922 (evm-rpc) and #11363 (data sections). Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only; the node is read as data
and never run. Partial: this registers data windows; the evm-rpc identity gate stays false. New code is MIT.

## Method

[replay.py](replay.py) runs `compare()` of [RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md)
with one change (each build is a folder of the twelve evm-rpc harness builds made by
[RE-011-i3922-evm-rpc-unwind-data-windows/extract.py](../RE-011-i3922-evm-rpc-unwind-data-windows/README.md)
`--build-root`, and every relocatable object in it is loaded), and `register()` of
[RE-001-i3925-vaults-rodata-literals](../RE-001-i3925-vaults-rodata-literals/README.md) with evm-rpc names. The rules
are those packets' rules: the compiled consumer equals its registered window outside zero-filled relocation fields;
the literal is a whole relocation-free `.rodata.*` input section reached by a PC32 field whose RIP operand ends the
instruction; the payload equals node #115 without masks, differs one byte to either side, and three bit flips per
section are detected; sections of other data-window packets are skipped (`--discover` searches every registered
consumer). Each section takes the owner of its first matching consumer window, not exclusive ownership.

## Result (see [offline.log](offline.log))

23 sections, 638 bytes, all raw-equal with no relocations, from 18 consumer windows, all reached by `lea`.

- evm-rpc first-party, 6 (95 B): jsonrpsee proc-macro parameter names and types of evm-rpc methods, read by the
  method futures 0x2d0bee0 (`newest_block`, `block_count`, `reward_percentiles`, `Option < Vec < f64 > >`:
  eth_feeHistory) and 0x2d018b0 (`Option < BlockId >`, `JsonStorageKey`).
- evm-rpc / vendored-crates, 1: `Invalid params`, read by 0x2d10f30.
- foundation dependency, 16 (529 B): upstream strings and tables (alloy-rpc-types `struct BlockOverrides`,
  `struct AccountOverride`, `Block identifier following EIP-1898`, http `authority implies host`, three copies of an
  80-byte url table, core `mid > len`, jsonrpsee `ErrorObject`).

## Reproduce

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/extract.py --build-root "$TMPDIR/rb"
git checkout -- research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/extract/
python3 research/work-items/RE-011-i3922-evm-rpc-rodata-literals/replay.py "$TMPDIR/rb" --discover --register
python3 tools/run_tests.py --only tests/test_evm_rpc_rodata_literals_115.py
```

The test needs only the committed files and the node. Nothing built is executed, and neither is the node.

## Not shown

- `.rodata` objects with relocations, merged string sections, and the literals of evm-rpc functions that have no
  harness build here.
