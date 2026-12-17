# RE-015: node #115 AwsName-gated directory removal (0x1563fc0, 342 B), relocation-qualified rebuild

Issue 3909 (constants identity gate: STATIC_CONFIG consuming code references). Component of the window: **storage** (inferred, see Ownership).
Target `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node is never executed.
RE-015-name-gated-cleanup-115 mapped this gate and its callees from the node bytes. This packet rebuilds the gate function itself.

## Result

- FDE `0x1563fc0..0x1564116` (342 B). The harness function `store::cleanup` (rustc 1.95.0, ThinLTO, jemalloc, linked with `--emit-relocs`) is 342 B.
  **281/342 B are raw-equal**, and every differing byte lies inside the 16 linker-emitted `.rela.text` fields (relocation-qualified). These 16 fields are exactly the node's 16 external operand fields.
- The AwsName set immediate `0x2000800a1` (bits 0, 5, 7, 19, 33 = Ec, NodeTestnet, NodeTestnet3, SoloTestnet, NvTestnet) is equal in both. It is produced by `matches!` over the stand-in AwsName enum.
- Newly registered window `node115-storage-name-gated-cleanup-gate-1563fc0` in `research/byte-windows/fp-storage.json`. Source `ours.bin`, relocations `records.json` `["relocations"]`. No node bytes are written into any credited file.
- No masked-equal twins. `tools/byte_window_overlaps.py` prints nothing.

## Observed (node bytes; offline.log, records.json)

- `kind != 2`: drop `dir` and return. `kind == 2`: force STATIC_CONFIG (GOT `0x64e0918`, constants force vtable `0x6411220`) and read `aws_name` (byte at +0x48). If it is in the set: drop and return.
- Otherwise: call `0x1500a60` (GOT; registered storage `is_dir`) with `(ptr, len)`. If true, call `0x1561530` directly (registered storage retry helper) with (`&(ptr, len)`, `"remove_dir"`, 10, 0).
  A non-null result is an error object, dropped through its vtable's first slot.
- Force a second, crate-local LazyLock (`.data` `0x64f01c0`, Once at `0x64f01d8`, force vtable `0x63fe250`), then drop `dir`.

## Source shape (inferred; harness/store/src/lib.rs)

```rust
pub fn cleanup(kind: Kind, dir: String) {
    if kind == Kind::C && !matches!(STATIC_CONFIG.aws_name, AwsName::Ec | AwsName::NodeTestnet | AwsName::NodeTestnet3 | AwsName::SoloTestnet | AwsName::NvTestnet) {
        if util::is_dir(&dir) { let _ = retry(&dir.as_str(), "remove_dir", 0); }
        LazyLock::force(&OTHER);
    }
}
```

`Kind`, `OTHER` (a `LazyLock<String>`), `util::is_dir` and the body of `retry` are stand-ins. The node bytes fix only the call shapes:
`is_dir` is in another crate (GOT call), and `retry` is in this crate (direct call), takes the path by reference, and has other callers.

## Negative results (variants.py, logged)

| variant | size | instructions matched |
|---|---|---|
| committed | 342/342 | 87/87 |
| `pub static OTHER` (reached through the GOT) | 336/342 | 84/87 |
| second `retry` caller not reached from main (LTO propagates `"remove_dir"` and 0 into `retry`) | 328/342 | 84/87 |
| `retry` whose path reference does not escape (argument promoted to `(ptr, len)` by value) | 313/342 | 72/87 |

## Ownership

- **Inference**: storage. The gate removes a directory through the storage `is_dir` and the storage retry helper. The direct call to `0x1561530` puts it in the same crate as that helper.
  It is not credited to constants, even though it inlines an AwsName set test and uses the force vtable `0x6411220`. A shared force vtable is not by itself proof of crate ownership.
- **Unknown**: the real names of the gate, Kind, the directory and the second LazyLock, and what the second LazyLock holds.

## Reproduce

```
python3 research/work-items/RE-015-node115-name-gated-cleanup-gate/verify.py --check   (no compiler needed)
python3 research/work-items/RE-015-node115-name-gated-cleanup-gate/verify.py --build   (cargo +1.95.0, offline vendored registry)
python3 research/work-items/RE-015-node115-name-gated-cleanup-gate/variants.py
python3 -m unittest tests.test_storage_name_gated_cleanup_gate_115
```
