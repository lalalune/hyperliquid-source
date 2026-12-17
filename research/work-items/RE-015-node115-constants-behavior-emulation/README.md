# RE-015 Node #115 Constants Behavior Emulation & Differential Closure

This packet runs pinned node #115 machine code inside the shared offline x86-64
interpreter `tools/x86_115.py` (never executing the captured binary) and checks
the four `constants` Rust crates against **314** emulated vectors:

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `constants` (Global configuration, Issue #3909)

## Emulated Node #115 Entry Points (`vectors.tsv`, 314 vectors)

1. **`AwsName::fmt` (`0x1774e60..0x17754f1`, 79 vectors):** All 79 discriminants
   `0..78` verified against `global_constants::AwsName` `Display`.
2. **`AwsName::from_str` (`0x1775500..0x1775dc6`, 123 vectors):** All 79 valid
   names plus 44 boundary/adversarial rejections (empty, case mismatches,
   whitespace, NUL bytes, overlong strings, non-UTF-8 `0xff`, near-misses)
   verified against `global_constants::AwsName::from_str`.
3. **`scheduled_factor` (`0x15474d0..0x1547529`, 80 vectors):** All 79 tags
   `0..78` on the fast path returning exact IEEE-754 `f64` bit patterns from
   `.rodata` `0x4671d0` plus the uninitialized slow path verifying
   `Once::call_once_force` dispatch (`vtable=0x6411220, loc=0x6411248`),
   verified against `node115_scheduled_factor::factor_bits` and
   `global_constants::scheduled_factor()`.
4. **`StaticConfig::new` (`0x17785f0..0x177876f`, 8 vectors):** Valid directory
   configurations (`S_IFDIR`) checking exact `{home_dir, cham_dir, code_dir,
   aws_name}` fields plus error/non-directory (`Err`, regular file `0x81a4`,
   symlink `0xa1ff`, FIFO `0x11a4`) panic dispatch to `"cham_dir does not exist: "`
   (`0x445b89`, loc `0x6411438`).
5. **`ChainName` (`0x14be010`) & `SpotMarkKind` (`0x22e20d0`) RMP `visit_str`
   (24 vectors):** All valid spellings plus unknown-variant inputs proving exact
   `serde::de::Error::unknown_variant` dispatch to `.data.rel.ro` variant tables
   `0x63f8748` (`["Local", "Sandbox", "Testnet", "Mainnet"]`) and `0x642d150`
   (`["Spot", "Mark", "ExternalPerp"]`), closing the previous unknown-variant
   error and two-step `Vec::reserve` growth exclusions in
   `src/node115-chain-name-codec` and `src/node115-spot-mark-codec`.

## Reproduction

```bash
python3 research/work-items/RE-015-node115-constants-behavior-emulation/emulate.py
python3 -m unittest tests/test_constants_behavior_emulation_115.py -v
```
