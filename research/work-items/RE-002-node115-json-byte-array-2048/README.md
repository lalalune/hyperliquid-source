# RE-002 #11389 · `serde_json` `deserialize_bytes` for `serde_bytes::ByteArrayVisitor<2048>` (0x3fd2880)

Foundation, dependency `vendored-crates`. Linux x86-64 node #115, ELF virtual addresses,
exclusive ends. Base commit `6a0b9458376cd95077c3db2a9b3b6f2f13301255`.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

The previously uncovered function in `[0x3fd2880, 0x3fd2cc1)` matches the complete
`<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deserializer>::deserialize_bytes::<serde_bytes::bytearray::ByteArrayVisitor<2048>>`
monomorphization compiled offline with `rustc 1.95.0` from vendored `serde_json 1.0.152`,
`serde_core 1.0.229`, and `serde_bytes 0.11.19`.

The candidate is the unlinked 1,089-byte function extracted from the post-ThinLTO object
without linking or executing the probe or target. Of these 1,089 bytes, 953 match raw bytes
directly, and all 949 bytes outside the 35 four-byte ELF relocation fields (`140` bytes:
7 `R_X86_64_PC32`, 16 `R_X86_64_PLT32`, 12 `R_X86_64_GOTPCREL`/`GOTPCRELX`) match with zero
differences. [records.json](records.json) records both SHA-256 digests, the compiled v0 symbol,
and every relocation offset, kind, addend, operand payload, and resolved destination. Both clean
offline builds also pass `unwind_compare_115.py` with `equal` across the FDE range, CFA
instructions, CIE, personality, LSDA, and action types.

## Observations

- Only two `E8` call sites in node #115 target `0x3fd2880`, both already independently matched:
  - `0x4083a13` inside `0x40833f0` (`alt-state-type-40833f0`, `LtHash` struct decoder, 2,972 B).
  - `0x36c5fc7` inside `0x36c5fa0` (`node115-json2-rest-36c5fa0`, `RawHash::deserialize`, 179 B).
- All ten internal callees (nine direct FDE calls plus `SliceRead::parse_str_raw` at `0x5c56f10`
  through GOT slot `0x64ea668`) are already independently matched and registered in node #115:
  `StrRead::peek_error` (`0x3ef1a90`), `SeqAccess::has_next_element` (`0x3f4cb30`),
  `PhantomData<u8>::deserialize` (`0x3f86140`), `StrRead::end_seq` (`0x3ef3560`),
  `Error::invalid_length` (`0x45a8f80`), `drop_in_place<std::io::Error>` (`0x3f38b20`),
  `Error::fix_position` (`0x4671240`), `StrRead::peek_invalid_type` (`0x3ef2ab0`),
  `drop_in_place<Result<Option<u8>, serde_json::Error>>` (`0x3f1b6d0`), and
  `SliceRead::parse_str_raw` (`0x5c56f10`). The remaining call/GOT targets are libc `memset`
  and `memcpy`, jemalloc `_rjem_sdallocx` (`0x635de30`), core overflow/cleanup panics
  (`0x1681da0`, `0x1681e40`, `0x1680cab`), and two calls to `_Unwind_Resume@plt` (`0x63f0a50`).
- [context.py](context.py) checks all seven `PC32` data references (`unchecked_data` in the shared
  comparator):
  - Four references (`+0x31b`, `+0x385`, `+0x39b`, `+0x3b1`) resolve to the `Expected` vtable at
    `0x647af80` with `(drop=0, size=0, align=1)` and formatter `0x3f146f0` (58 B, independently
    registered as `node115-deps-wave-alloy-serde-3f146f0`), which formats the template string at
    `0x43d11d` (`a byte array of length `) with the `u64` constant `2048` at `0x4599d0`.
  - Three panic location references agree with node #115 to the exact line and column under
    `serde_json 1.0.152`: `+0x3d2` (`0x647dd08`, `read.rs:570:9` in both target and probe) and
    `+0x3df` / `+0x3ec` (`0x647de00`, `de.rs:1750:17` in both target and probe). Paths still
    differ (`/home/ubuntu/hl/code_Mainnet/z_vendor/...` vs `/w/src/global-constants/vendor/...`).
    No target address or data byte is placed into [bodies.bin](bodies.bin).

## Inference and limits

- This window is pure vendored `serde_json` + `serde_bytes` code with no first-party strings, so
  it is attributed to `foundation` / `vendored-crates` alongside sibling packets under `#11389`.
- `harness/app/src/main.rs` (`#![forbid(unsafe_code)]`) models the two call sites (`mod a` and
  `mod b`) through a minimal 5-line `RawHash([u8; 2048])` wrapper delegating to
  `serde_bytes::deserialize` plus secondary callers (`read_u8_map`, `read_u8_pair`, `missing`,
  `unknown`, `read_file`) and the sibling `jem_alloc` stand-in so the shared callees and
  `_rjem_sdallocx` deallocation calls stay out-of-line. Only `0x3fd2880` is claimed here.
- The harness builds with `codegen-units = 2` so `ByteArrayVisitor<2048>::visit_seq` and
  `visit_bytes` land in the same pre-ThinLTO CGU as `deserialize_bytes` while `deserialize_bytes`
  retains cross-CGU `hidden` linkage (`sub rsp, 0x1828` and `mov rax, rbx`). The original node
  CGU count is not claimed; `neg_cgu16` demonstrates that splitting `ByteArrayVisitor<2048>` into
  a separate pre-ThinLTO CGU leaves an extra 2,033-byte stack spill and changes length to 1,167 B.
- Three source negative controls (`neg_width` `2047` -> 1,089 B with 13 non-relocation byte
  differences, `neg_one_error_drop` -> 1,052 B, and `neg_cgu16` -> 1,167 B) plus eight
  single-bit corruptions and a one-byte relocation shift are verified to fail. No component
  progress gate is requested.

## Reproduce

Run at repository root with Python 3, `cargo +1.95.0`, and `rustc +1.95.0` with target
`x86_64-unknown-linux-gnu`. All crates resolve offline from the locked `harness/app/Cargo.lock`
(zero registry entries) under a temporary empty `CARGO_HOME`. Neither the probe nor node #115
is executed.

```sh
p=research/work-items/RE-002-node115-json-byte-array-2048
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_json_byte_array_2048_115.py
```

Initial capture uses `--write`. [offline.log](offline.log) records the two clean offline builds,
unwind comparisons, three source negative controls, eight bit-flip controls, shifted-relocation
rejection, and static context checks.
