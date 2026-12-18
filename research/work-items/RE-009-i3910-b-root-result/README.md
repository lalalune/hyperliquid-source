# RE-009 #3910 • Ownership of the exchange capture result

Storage, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses. Static analysis only.

## Ownership across the diagnostic

The [capture correspondence](../RE-009-node115-cross-layout-root-captures/README.md)
establishes the 59 slots, two layouts and their common reducer. Both
builders call 0x54423c0 and compare AL with 4. On equality the builder
passes ownership through slot 0x64df500 to 0x141a250. Otherwise two
16-byte zero stores and one zero byte initialize a leaf at rsp+0x80
and R13B becomes 1. On return and on unwind this flag guards disposal
of the retained input at rsp+0x18 via 0x4e51090.

| Builder | Dispatch | Normal input drop | Result drop on unwind | Conditional input drop on unwind |
|---|---|---|---|---|
| 0x4e34320 | 0x4e34964 | 0x4e34c25 | 0x4e34cb9 | 0x4e34cc8 |
| 0x4e34ce0 | 0x4e35324 | 0x4e355e5 | 0x4e35679 | 0x4e35688 |

The result destructor at 0x4e51aa0 visits 48-byte rows on the nested
path. The row destructor reads the tag after the index. This matches the
existing node115-abci ReductionNode and ReductionRow types. The storage
implementation in src/node115-db/checkpoint-hash/exchange.rs isolates the
transition from the visitor, reducer and timing callbacks. The callbacks
remain supplied by the caller. Their bodies, input type and the two large
builders remain outside this byte comparison.

## Comparison

The probe retains the real Rust result destructor by taking its address.
The linker emits the original relocations. The verifier locates two
separate STT_FUNC symbols, compares each with a complete target FDE and
resolves every field independently. No target operand enters the build.

* At +0x3e and +0x9e the call goes to the same row destructor at
  0x5b26420. Its independent comparison is callee evidence only.
* At +0x6d and +0xbf slot 0x64df4a0 resolves to 0x635de30,
  _rjem_sdallocx. At +0xcd slot 0x64df4c0 selects panic_in_cleanup
  at 0x1680cab. The live comparison checks the helpers' extents and
  bytes outside their own linker fields.
* At +0xc7 the PLT entry at 0x63f0a50 binds _Unwind_Resume.
  Neither destructor has literal or vtable references.

The [records](records.json) include raw differences and both sets of
operands. Upstream commit 166a594cb0 registered 0x4e51aa0 in the
[ABCI copy set](../../byte-windows/exact-copies.json) during integration.
This packet independently rebuilds the result and adds no windows.
187 of 209 bytes agree raw and
185 of 185 agree outside the six four-byte fields. No raw-equal credit.
The [offline log](offline.log) includes a snapshot of the upper disjoint
candidate set. That set excludes some shared functions and cannot supply
the full storage denominator. Identity and vtable closure remain open.

## Reproduction

Run at repository root with the vendored dependencies, rustc 1.95.0,
gcc-13 and pyelftools 0.33. The verifier uses the image reader from
[hub owners](../RE-009-i3910-b-hub-owners/verify.py).

```sh
p=research/work-items/RE-009-i3910-b-root-result
export CARGO_HOME=$(mktemp -d "$PWD/work/empty.XXXXXXXX")
bash "$p/rebuild.sh" work/storage-b/rebuilt
bash "$p/rebuild.sh" work/storage-b/rebuilt-2
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --target-dir work/storage-b/hashtests
python3 -B -m unittest discover -s tests -p test_storage_b_root_result_115.py -v
python3 tools/byte_window_overlaps.py
make fde-index
python3 -B research/work-items/RE-009-i3910-b-hub-owners/census.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: At base 5978c354e7b99cf9945660656bae326472edcff3
the [upper census](../RE-009-i3910-b-hub-owners/offline.log) still listed
0x4e51aa0 as uncovered. The new comparison and tests link both storage
callers to the destructor and check when a partially populated input is
released. The first 137-byte Rayon trial had a different argument layout
and a 613-byte bridge helper instead of 715 bytes. The subsequent
[dispatch packet](../RE-009-i3910-b-root-dispatch/README.md) resolves it.

Test results: Linux x86-64 merged with 2d65fbbc2e, 15 Rust tests
and five Python tests passed. The corruption tests change every source
and target byte individually and also exercise a wrong recursive call,
swapped GOT entry, dispatch status and unwind guard. The original ABCI relocation
failure passed on rerun after sync. The isolated suite at 6bf8c5b630
stopped at test_action_dispatch_spec_clone_115 with a stale records
error. No full-suite pass is claimed.

Runtime logs: [Offline comparisons, tests and census](offline.log).
No node or visor execution was used.
