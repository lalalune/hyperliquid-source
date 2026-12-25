# RE-002 #11363 · Forward ELF64 `.plt`, `.init_array`, `.fini_array`, constructor `.rela.dyn`, and `.got` disk slots

Target: Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. No gate request.

## Summary

Independent MIT Rust serializer ([emit.rs](emit.rs), `#![forbid(unsafe_code)]`, compiled with
`rustc +1.95.0`) + forward verifier ([build_and_verify.py](build_and_verify.py)) reproducing
**20,840 raw-equal bytes** across **311 disjoint data windows** (0 masks, 0 patches) in
`research/data-windows/elf-plt-init-fini-got.json`:

| Section | Reconstructed bytes | Section coverage | Forward basis |
|---|---:|---:|---|
| `.plt` | 4,464 B | 100.00% | PLT0 + 278 `R_X86_64_JUMP_SLOT` stubs derived strictly from registered `RE-001-node115-i3929-b/loader.bin` `.rela.plt` and `.got.plt` |
| `.init_array` | 1,344 B | 100.00% | 168 explicit-addend RELA disk slots (zero-filled per x86-64 ELF / `rust-lld` rule) |
| `.fini_array` | 8 B | 100.00% | 1 explicit-addend RELA disk slot (`crtbeginS.o __do_global_dtors_aux`) |
| `.rela.dyn` | 4,056 B | +169 entries | `.fini_array` (1) + `.init_array` (168) `R_X86_64_RELATIVE` records forward-ordered from registered `.text` byte-windows (`ARGV_INIT_ARRAY` `.init_array.00099` first, then 167 unprioritized constructors in strictly increasing `.text` VA order) |
| `.got` | 10,968 B | 18.08% (1,371 slots) | Explicit-addend RELA disk slots backed strictly by already-registered `.rela.dyn` windows in `source_shards.json` |
| **Total** | **20,840 B** | **311 windows** | `plt_init_fini_got.bin` SHA-256 `4908b4895cb65bfa9ba36e0efbd526dda572c7a5dfb5eea3c335f6a5aa84800c` |

**Not registered.** The shard is kept as this packet's window list, but `research/data-windows.json` does not name it, because
`tools/byte_progress.py` refuses each window: `.plt` lies in an executable section; the `.init_array`, `.fini_array` and `.got`
windows hold nothing but relocation slots, whose zero words give no byte to compare; and `node115-init-fini-relative-prefix`
already registers the `.rela.dyn` range at `0x6be8` with the same bytes. The comparison below still holds.

## Anti-circularity and live toolchain verification

- Zero Node `#115` `.rela.dyn`, `.plt`, `.init_array`, `.fini_array`, or `.got` bytes are read
  prior to final byte-for-byte comparison.
- `build_and_verify.py` compiles a fresh `#![forbid(unsafe_code)]` Rust PIE probe with `rustc +1.95.0`
  and verifies empirically on live `rust-lld` output:
  1. Exact x86-64 PLT0 + `PLT[i]` stub instruction encoding,
  2. `.init_array.00099` (`ARGV_INIT_ARRAY`) ordering before unprioritized `.init_array`,
  3. All-zero 8-byte disk representation for `.init_array`, `.fini_array`, and explicit-addend `.rela.dyn`-backed `.got` slots.
- 5/5 corruption controls (mutated PLT displacement, broken `.init_array.00099` priority, non-zero `.got` byte, shifted `.fini_array` addend, mutated PLT0 opcode) are rejected even under `python3 -O -B`.

## Reproduction

```sh
(cd research/work-items/RE-002-i11363-plt-init-fini-got && sha256sum -c MANIFEST.sha256)
python3 -O -B research/work-items/RE-002-i11363-plt-init-fini-got/build_and_verify.py --check
python3 -O -B -m unittest tests/test_i11363_plt_init_fini_got_115.py
```
