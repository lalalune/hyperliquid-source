# RE-001-i3922-margin-band-3671530

Static binary-evidence and clean-room `rustc 1.95.0` reconstruction packet for uncovered **Node #115** (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE **`0x3671530..0x3671719` (`489 B`, FDE index `52830`, FDE VA `0xdfdddc`, CIE `0xca6ed8`, `LSDA = None`)**: a pure `f64` function that turns an asset's first margin tier into a band width.

Filed under the RE-001 **#3922** allocation. The evidence below points to **risk** (#3916) and **assets** (#3908) code, not to EVM JSON-RPC. Addresses are virtual addresses in the target ELF. Static analysis only: no captured binary is executed.

## Prior work

- #11362 lists `0x3671530/489` as an unregistered function in its "assets (packet, lead)" group.
- #12750 (closed) replays the caller `0x38b97a0` with this function **hooked**. It reports that the returned `f64` is never read there and leaves open whether this function can panic.

Neither describes the function's own behavior. This packet adds that and the byte-exact reconstruction.

## Question answered

What does `0x3671530`, which the oracle price computation calls once per entry, compute from the asset metadata?

## Observations

With `asset` as the word at `rsi+0x08`, and `floor` as the `f64` at `rcx+0x08`:

1. If the asset tag byte is not `1`, the fraction is `0.0`.
2. Otherwise the row `asset % 10000` is read from a vector of `0x20`-byte rows. If it does not exist, an error with tag `0x64` and the asset index is built and dropped at once, and the fraction is `0.05`.
3. If it exists, the `u32` at row `+0x18` goes to the registered resolver `0x3c43150`, which returns a reference to a tier map. The fraction is `1.0 / max_leverage`, where `max_leverage` is the byte at `+0x18` of the first tier's value, or `3.0` if the map is empty.
4. `band = max(floor, fraction)`. A NaN floor yields the fraction.
5. If `r8b` is zero the result is `band`. Otherwise it is `0.25 * band + a`, where `a` is `0.03` for kind `2` and `0.0` for any other kind.

- **Tier map.** The map is an ordered tree or a ring buffer, chosen by `isize::MIN` in the first word. Tree nodes hold the length at `+0x1c2` and edges at `+0x1c8`; ring entries are `0x28` bytes apart.
- **Caller.** There are 0 direct `E8` calls and 0 `E9` tail calls. The only reference is GOT slot `0x64e8cd0`, used by one indirect call at `0x38b9d06` inside `0x38b97a0` (FDE `61538`, no registered window). That call always passes a nonzero scale flag.
- **Panics.** The body has no panic call of its own. The resolver it calls has one, for an unknown table id.

All eight four-byte RIP-relative fields resolve to the expected address; `evidence.json` lists each with its role. Both callees are already registered: the resolver `0x3c43150` and the error destructor `0x36dae30`.

## Inferences

- `1 / max_leverage` is an initial margin fraction, so the result reads as a margin-based tolerance around a price. The name `margin_band` is descriptive only.
- Which price kind the value `2` stands for is **not** established here.
- Because #12750 found the result unused at the only call site, this function has **no observed effect** on that caller's price.

## Reconstruction result

`harness/` is an independently written, zero-dependency `#![forbid(unsafe_code)]` crate pair built with `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1` and no special compiler flags.

| Measure | Result |
| --- | --- |
| Extent | `489 / 489 B`, no LSDA |
| Non-relocation bytes | **`457 / 457` (`100.00%`)**, `relocation_qualified = True` |
| Raw-equal bytes | `458 / 489` (the rest lie in the 32 relocation bytes) |
| Relocations | `8 / 8` offsets, kinds and target addresses |
| `f64` literals | `6 / 6` equal to the target `.rodata` values |
| Tamper controls | `10 / 10` single-byte mutations rejected |

```sh
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3922-margin-band-3671530/harness/Cargo.toml
python3 -B research/work-items/RE-001-i3922-margin-band-3671530/verify.py --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_margin_band_3671530_115.py
(cd research/work-items/RE-001-i3922-margin-band-3671530 && sha256sum -c MANIFEST.sha256)
```

## Limitations

- **Source shape is not unique.** Several ways of splitting the row lookup and the leverage step into helpers gave the same bytes.
- **Error type is a stand-in.** The target shows the two-byte tag, the payload offset and a `0x70`-byte stack slot. The harness adds variants that give the type this size and a destructor large enough to stay out of line. They are not recovered variants.
- **Call through a pointer.** The harness calls the function through an opaque function pointer. Otherwise the compiler passes some fields by value, which the target's cross-crate call does not do.
- **Callee bodies are stand-ins.** The resolver in `harness/ext` only reproduces the call boundary. Its own bytes are not compared.
- Crate, type and function names are descriptive placeholders, not recovered identifiers.
- No window is registered in `research/byte-windows.json` or `research/byte-windows/*.json`, no existing file is modified, and no acceptance gate changes.

## Next step

Replace the hook in the `0x38b97a0` replay with this function and confirm the result is unused on every path.
