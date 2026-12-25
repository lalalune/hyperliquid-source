# RE-011 #3922 · evm-rpc: .data.rel.ro input sections at PC32 references of the evm-rpc harness builds

Refs #3922 (evm-rpc) and #11363 (data sections). Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only; the node is read as data
and never run. Partial: this registers data windows. It does not close the evm-rpc data, relocation or vtable work,
and the evm-rpc identity gate stays false. New code is MIT.

## Question

Which complete `.data.rel.ro` input sections (vtables, panic `Location`s, `&str` records) that registered code reads
can be reproduced, slot by slot, from the twelve evm-rpc harness builds that already reproduce that code?

## Method

[relro.py](relro.py) is [RE-001-i3925-vaults-relro/relro.py](../RE-001-i3925-vaults-relro/README.md) with only the
build list, packet paths, window id prefix (`node115-evmrpc-relro-`) and shard suffix (`-evm-rpc-relro.json`)
changed; its checks are those of [RE-009-i3910-storage-relro](../RE-009-i3910-storage-relro/README.md), loaded
unchanged. The builds are the twelve evm-rpc harness builds run by
[RE-011-i3922-evm-rpc-unwind-data-windows/extract.py](../RE-011-i3922-evm-rpc-unwind-data-windows/README.md)
`--build-root` (ten `build.sh` captures, the forwarder-response-drops `cargo rustc -C save-temps` build and the
jsonrpsee-server-glue `RUSTFLAGS=-C save-temps` build). The rules:

- a consumer is a compiled function equal outside zero-filled relocation fields to a registered node #115 window of
  any component;
- a PC32 field of that function must name a whole `.data.rel.ro*` input section, and the decoded RIP operand must
  end the instruction;
- every `R_X86_64_64` slot of the compiled section must sit where node `.rela.dyn` has an `R_X86_64_RELATIVE` word,
  the slot sets must be the same, and each node addend must hold the compiled slot target (a function body equal
  outside its own relocation fields, or the same string bytes);
- all other bytes must be equal without mask; sections made only of pointer slots, and sections another data-window
  packet already registered, are left out.

Method note: the 8-byte pointer slots are zero in the file and their values are the `.rela.dyn` addends of #115
(recorded per slot in [records.json](records.json)); the check is that each addend is the start of the compiled slot
target, not that the value was produced by a link. Each section takes the component of its first matching consumer
window and the dependency tag that `origin()` derives from its slot targets (std/core/alloc or `z_vendor` paths),
else the consumer tag. That names one consumer, not exclusive ownership.

## Result (see [offline.log](offline.log))

178 sections, 8,384 bytes, 657 pointer slots, from 105 consumer windows: 85 vtables, 92 `Location`s and 1 `&str`
record. `--verify` re-reads every section, slot addend, string and PC32 operand from the node without building.

| Component / dependency | Sections | Bytes |
| --- | ---: | ---: |
| evm-rpc (first-party) | 6 | 192 |
| evm-rpc / vendored-crates | 9 | 304 |
| foundation / vendored-crates | 139 | 6,880 |
| foundation / rust-std | 18 | 720 |
| foundation / rust-core | 4 | 192 |
| foundation / rust-alloc | 2 | 96 |

- The 6 first-party rows are serde `Expected` vtables (32 B) read by the ParamsObject readers 0x1e6e3c0, 0x1e74760,
  0x1ec4460, 0x1f16510, 0x1f1ee60 and 0x1f4cb80; slot 24 is the registered evm-rpc `Expected::fmt` 0x29b02f0.
- The 9 evm-rpc/vendored-crates rows are jsonrpsee `RpcModule::register_async_method` callback vtables (drop
  of the method closure at +0, the evm-rpc method futures such as 0x2d0bee0, 0x2d0a2e0, 0x2d05000, 0x2d0d290,
  0x2d09990, 0x2d0b590 and 0x2d03c50 at +24) and the `model::registration` callback vtable 0x6450758. They follow
  the tag of their consumer windows (jsonrpsee generic code instantiated for evm-rpc).
- The 163 foundation rows are upstream tables read by foundation-owned dependency windows that the evm-rpc
  harnesses also rebuild: 92 `Location`s (url 66, alloy-consensus 20, alloy-eip2930 4, const-hex 2), one `&str` record and 70
  vtables (serde `Expected`, std `Once` closures, `Debug`/`Display` and drop vtables). Dependency credit only.
- Every function slot target (315 distinct) is already a registered window.
- Rejected candidate addresses (one line each in offline.log): 1,523 already covered by another packet (`taken`),
  725 with a slot target whose compiled body is not equal (`function differs`), 122 with differing bytes, and a few
  others (`slot set`, string, unresolved symbol).

Effect on the evm-rpc vtable gaps of [RE-011-i3922-evm-rpc-call-targets](../RE-011-i3922-evm-rpc-call-targets/README.md):
of the 193 `.data.rel.ro` destinations read by the 200 inventory functions, 72 now sit in a data window (was 65);
121 remain. Most of those are read by functions whose packets commit only bodies (no harness build here).

## Reproduce

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/extract.py --build-root "$TMPDIR/rb"
git checkout -- research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/extract/
python3 research/work-items/RE-011-i3922-evm-rpc-relro/relro.py "$TMPDIR/rb" --register
python3 research/work-items/RE-011-i3922-evm-rpc-relro/relro.py --verify
python3 tools/run_tests.py --only tests/test_evm_rpc_relro_115.py
```

The builds take about 30 minutes and 11 GB here and need rustc 1.95.0 and the locked crates of each harness.
`--verify` and the test need only the committed files and the node. Nothing built is executed, and neither is the node.

## Not shown

- Data for the 121 remaining `.data.rel.ro` destinations and the `.rodata` objects of evm-rpc functions without a
  harness build.
- Exclusive ownership of shared tables: a section is credited to its first matching consumer only.
