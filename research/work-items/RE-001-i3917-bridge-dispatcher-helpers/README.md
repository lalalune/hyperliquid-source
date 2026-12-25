# RE-001 #3917: Bridge2 dispatcher helper (`map_56`)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Established result

`0x3c6f090..0x3c6f16b` is a complete 219-byte `.eh_frame` FDE. The Rust 1.95.0 probe reconstructs the existing MIT `L1Map` `Rows`/`Either` iterator and `collect_seq` serialization shape for 32-byte keys and 24-byte values (56-byte entries).

The offline, locked, thin-LTO, 16-CGU compiler body has one PLT32 relocation at offset 206. All 215 other bytes equal the target. The relocation is the source's `collect_seq` call; the target's direct call resolves to `0x4193a90`. This is **relocation-qualified equality**, not raw equality. Only the compiler-produced `bodies.bin` is registered; no target operand is transplanted.

`verify.py` authenticates the target digest, rebuilds offline, checks the exact FDE extent and object extent, resolves ELF relocation metadata, checks the direct destination, and rejects an omitted relocation mask, a non-relocation byte flip, and start/end extent corruption. `offline.log` preserves the compiler invocation output. Neither ELF is executed.

`records.json` names the manifest relative to the repository and the symbol without its hash. Before 2026-12-25 it held the path of one clone, and the check failed in every other clone. The body and the relocation did not change.

## Limits and remaining work

- Only `0x3c6f090..0x3c6f16b` is covered. The FDE was already registered as `node115-dcopy-3c6f090` with the same compiler body but without a container reconstruction. This packet refreshes that existing record in place; it adds no bytes or windows and does not inflate a component-wide denominator. No full node equivalence claim is made.
- The `Rows`/`Either` shape and 56-byte entry stride are established. Key/value semantics are not established by this generic body.
- The candidate `lfd` helper `0x44f9a70..0x44f9bc2` (338 bytes) remains unmatched; the last probe was 255 bytes.
- The candidate `r` helper `0x44f9bd0..0x44f9d67` (407 bytes) remains unmatched; the last probe was 414 bytes.
- Nested callees (including `collect_seq`), exception/data/vtable closure, and the Bridge `identity` acceptance gate remain open. No acceptance gate is changed.

## Reproduce

```sh
python3 -B research/work-items/RE-001-i3917-bridge-dispatcher-helpers/verify.py
python3 -B -m unittest tests.test_bridge_i3917_dispatcher_helpers_115 -v
```
