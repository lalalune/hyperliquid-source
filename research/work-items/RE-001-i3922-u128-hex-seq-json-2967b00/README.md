# RE-001-i3922-u128-hex-seq-json-2967b00

Static binary-evidence and clean-room `rustc 1.95.0` reconstruction packet for uncovered **Node #115** (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE **`0x2967b00..0x2967d02` (`514 B`, FDE index `33711`, FDE VA `0xd728e8`, CIE `0xca6ed8`, `LSDA = None`)**: the compact JSON array serializer for a `[u128]` slice whose elements are written as `0x`-prefixed hexadecimal strings.

Part of **#3922** (`evm-rpc`; cross-referenced with #11362 and #3921). Addresses are virtual addresses in the target ELF. Static analysis only: no captured binary is executed.

## Prior work

- #11362 lists `0x2967b00/514` as an unregistered function with an older `ruint` crate lead.
- A comment on #3921 (`8050863107`) already identifies it as `alloy-serde` `quantity::vec::serialize`, used by the `evm-rpc` FeeHistory writer (`0x25b8400`).

This packet does not claim that identification. It adds the byte-exact reconstruction, the resolved references and the panic location, all of which are consistent with it.

## Question answered

What does the only uncovered callee of the registered JSON map-entry writer `node115-i3922-server-macro-25b8400` do with the `(ptr, len)` pair it receives, and what exact wire form does it produce?

## Observations

- **Signature.** `rdi`/`rsi` are a slice pointer and element count, `rdx` is the serializer. `rax` is null on success, otherwise a boxed error.
- **Caller.** A scan of `.text` and `.rela.dyn` finds 0 direct `E8` calls, 0 data references and exactly 1 `E9` tail call, at `0x25b8489` inside `node115-i3922-server-macro-25b8400` (FDE `23364`). That caller writes the key and a `:`, then loads `rdi`/`rsi` from words 1 and 2 of a three-word value.
- **Element type.** Elements are 16 bytes apart and loaded with aligned `movaps`, then stored with `movups` into an 8-byte-aligned two-limb value.
- **Wire form.** `[`, then each element, separated by `,`, then `]`. An empty slice produces `[]` on a separate path. The format template at `0x6021e2` is `c12000806000`, which is `{:#x}`.
- **Buffer.** Text is formatted into a 128-byte stack buffer with its length word at `+0x80`. Only the length is initialized. The `fmt::Write` vtable at `0x644a7e0` records size `0x88`, align `8`.
- **Source location.** A formatting failure panics through `core::result::unwrap_failed` with the embedded location `/home/ubuntu/hl/code_Mainnet/z_vendor/ruint/src/support/serde.rs:48:10`.
- **Errors.** Writer failures go through the boxed error constructor `0x5c54780`, as a tail call before any element is written and as a normal call afterwards.

All 24 four-byte RIP-relative fields resolve to the expected address; `evidence.json` lists each with its role. Every callee is already registered: `write_all` `0x22f2f70`, escaped-string writer `0x25bf160`, `Uint<128, 2>` `LowerHex` `0x29fcf00`, error constructor `0x5c54780`, `core::fmt::write` `0x1680500` and `unwrap_failed` `0x1680c30`.

## Inferences

- The body is a monomorphization of generic library code (vendored `ruint` serde support driven by a `serde_json`-style compact sequence writer). It is **not first-party node logic**, and no first-party component credit is claimed.
- `evm-rpc` is the research allocation, taken from the #3922 work item that covers the caller. The caller window itself is registered as a published-crate (`serde_json`) rebuild under `foundation`. The FeeHistory attribution comes from the #3921 comment. Which field carries this list is **not** established here.

## Reconstruction result

`harness/` is an independently written, zero-dependency `#![forbid(unsafe_code)]` crate pair built with `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1` and no special compiler flags.

| Measure | Result |
| --- | --- |
| Extent | `514 / 514 B`, no LSDA |
| Non-relocation bytes | **`418 / 418` (`100.00%`)**, `relocation_qualified = True` |
| Raw-equal bytes | `421 / 514` (the rest lie in the 96 relocation bytes) |
| Relocations | `24 / 24` offsets, kinds and target addresses |
| Tamper controls | `10 / 10` single-byte mutations rejected |

```sh
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3922-u128-hex-seq-json-2967b00/harness/Cargo.toml
python3 -B research/work-items/RE-001-i3922-u128-hex-seq-json-2967b00/verify.py --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_u128_hex_seq_json_2967b00_115.py
(cd research/work-items/RE-001-i3922-u128-hex-seq-json-2967b00 && sha256sum -c MANIFEST.sha256)
```

## Limitations

- **Source shape is not unique.** Mapping the opening and empty-closing bracket errors at two separate sites gives the same instructions but swaps the last two cold blocks (tail-called error constructor and unwrap panic). Joining the two writes with `and_then` and mapping the error once gives the target order. Behavior is identical, so the match does not show which form the original source uses.
- **Buffer representation is a safe substitute.** The empty state is an enum niche in the length word, which leaves the text bytes unwritten without `unsafe`. The original most likely uses an uninitialized byte array.
- **The string argument is split.** Safe code cannot build the target's unchecked `&str`, so the harness passes the buffer pointer and length as separate parameters in the same registers.
- **Callee bodies are stand-ins.** The sink, escaped-string writer, hex formatter and error constructor in `harness/` only reproduce the call boundary. `black_box` in two of them keeps their arguments live. Their own bytes are not compared.
- Crate, type and function names are descriptive placeholders, not recovered identifiers.
- This packet registered no window itself. The registry has the function as `node115-vendored-u128-hex-seq-json-2967b00` (component foundation, tag vendored-crates: the only Location is in vendored ruint. The name from alloy-serde in the comment is not confirmed). The packet is additive: no existing file is modified, and no acceptance gate changes.

## Next step

Follow the callers of `0x25b8400` to confirm the FeeHistory attribution and identify the field that carries this list.
