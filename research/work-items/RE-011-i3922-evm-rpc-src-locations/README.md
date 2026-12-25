# RE-011 #3922 · evm-rpc: the 57 evm_rpc/src panic Location records as data windows

Refs #3922 (evm-rpc) and #1363 (data sections). Linux x86-64 node #15, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never executed. Partial: this adds
data windows only. It changes no function count and the evm-rpc identity gate stays false. New code is MIT.

## Claim

`.data.rel.ro` of #15 holds 57 `core::panic::Location` records that name a file under `evm_rpc/src/` and that no
earlier data window covered: evm_rpc.rs 19, evm_store.rs 20, method_router.rs 9, expensive_call_limiter.rs 5,
evm_write_forwarder.rs 2, reth_rpc_helpers_copied.rs 2. A Rust 1.95.0 probe emits one 24-byte record for each of the 57
distinct (file, line, column) triples, and all 57 #15 records are raw-equal to the probe record with the same triple
([offline.log](offline.log)). They are registered as 57 data windows (1,368 B, 57 relocation words, first-party
`evm-rpc`, no dependency tag) in `research/data-windows/evm-rpc-src-locations.json`.

## What the comparison shows, and what it does not

- Observation: each record is one `R_X86_64_RELATIVE` word (zero in the file) whose `.rela.dyn` addend points to the
  `evm_rpc/src/...` name in `.rodata`, then the name length (u64), the line and the column (u32 each). No other
  dynamic relocation falls inside a record. `locations.py --verify` checks this against #15.
- Observation: the probe ([probe-src](probe-src)) places one `Location::caller()` call (alias `L`) at each line and
  column, in files at the same workspace-relative paths. Rustc emits each record as its own 24-byte `.data.rel.ro`
  input section with one `R_X86_64_64` to the name.
- Limit: the lines and columns were read from #15 (`target.json`) and the slot addends are #15 `.rela.dyn` values.
  Equality confirms the record layout, the path spelling and which file each record names; it says nothing about the
  source text at those lines, and it is not a reproduction of the evm-rpc code that panics there.
- Ownership: a record is credited to evm-rpc because it names a file of the `evm_rpc` crate. reth_rpc_helpers_copied.rs
  holds code copied from reth into that crate; its two records stay first-party evm-rpc like the file.
- Effect on [RE-011-i3922-evm-rpc-call-targets](../RE-011-i3922-evm-rpc-call-targets/README.md): of the 191
  `.data.rel.ro` destinations read by the 192 counted inventory functions, 129 now sit in a data window (was 72);
  62 gaps remain, mostly vtables of method futures and handler closures (last line of offline.log; the files of that
  packet are not rewritten here).
- Unknown: the file-name strings sit in merged `.rodata` and are not registered here.

## Reproduce

```sh
P=research/work-items/RE-011-i3922-evm-rpc-src-locations
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/locations.py --verify
python3 tools/run_tests.py --only tests/test_evm_rpc_src_locations_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/locations.py --build DIR` (new directory), then `--objects DIR`;
`--scan` rewrites `target.json` (records already covered by another data window are left out) and `--register` the
data windows. `offline.log` holds the output of every step. The script is
[RE-001-i3914-l1-shared-src-locations/locations.py](../RE-001-i3914-l1-shared-src-locations/README.md) with the path
prefix, probe crate layout (lib path plus path-attribute modules), shard and window ids changed.
