# RE-012 #3927: `<&anyhow::Error as Display>::fmt` at 0x29b0270

- Component ID: `node-runtime` (issue #3927); registered with `dependency: rust-core`, as the same
  instantiation `0x4e395b0` is under transport (`node115-rateconfig-4e395b0`).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Question: what is the 11-byte set-C function `0x29b0270` of the node-runtime function inventory
  ([RE-012-node115-node-runtime-function-inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv),
  rule `private-callee;call`, callers `0x2a45950 0x2aeaef0 0x2cb6500`), and does a compiled body match it?
- Claim status: observation (bytes, FDE, destination, references) and compiled match outside one PLT32 field.

## Evidence (ELF virtual addresses, ends exclusive)

- `0x29b0270..0x29b027b` is one complete `.eh_frame` FDE of 11 bytes, followed by `int3` padding:
  `48 8b 07 48 8b 38 e9 rel32`, that is `mov rax,[rdi]; mov rdi,[rax]; jmp 0x1456ae0`.
- `0x1456ae0` is the registered window `node115-vendor-1456ae0`, anyhow 1.0.86
  `anyhow::fmt::<impl ErrorImpl>::display`. Two loads through `&&anyhow::Error` (the `&T` and the
  error's inner pointer) and a tail call to `display` are `<&anyhow::Error as Display>::fmt`, where
  anyhow's own `Display for Error` is inlined.
- It is only address-taken: `lea` RIP-relative references at `0x2a45ab0` and `0x2a45d9b` (in `0x2a45950`),
  `0x2aeb6f7` (in `0x2aeaef0`) and `0x2cb6d17` (in `0x2cb6500`). These are formatting arguments
  (`fmt::Argument` function pointer), which is the inventory's caller rule.
- Four other 11-byte FDEs have the same shape and destination (one copy per codegen unit):
  `0x14c29f0`, `0x16cb760`, `0x4746660` (unregistered; not node-runtime inventory rows) and `0x4e395b0`
  (registered under transport). They are listed in `records.json` and get no credit here.

## Implementation and comparison

`crate/` is an MIT probe: `render(e: &anyhow::Error, out: &mut String)` does `write!(out, "{}", e)`, so the
format argument uses `<&anyhow::Error as Display>::fmt`. `anyhow` is the repository's vendored 1.0.86
(`src/node115-base/vendor/anyhow-1.0.86`); nothing is downloaded. `build.sh` builds it with rustc 1.95.0,
ThinLTO, checked overflow and `--emit-relocs`, offline and locked.

`verify.py` takes the unique probe symbol `<&T as core::fmt::Display>::fmt` whose `R_X86_64_PLT32` field at +7
names `anyhow::fmt::<impl ErrorImpl>::display`, and compares it with `byte_progress.compare` (`compiled.hex` holds the 11 compiled bytes as hex): 7/7 non-relocation
bytes equal, 7/11 raw (the rel32 differs), one PLT32 field whose #115 value lands on `0x1456ae0`. Two fresh builds
are byte-identical (probe SHA-256 `8a195bc7...b282bc`).

Controls (`records.json` `controls`): all 56 single-bit flips of the seven non-relocation bytes are rejected;
10- and 12-byte extents are rejected; a jump to another destination fails the destination check.

## Results and limitations

- One new node-runtime window (`rust-core` dependency), 11 bytes, relocation-qualified. No gate changes;
  identity stays false.
- The callers `0x2a45950`, `0x2aeaef0` and `0x2cb6500` are not compared; which format strings use this argument
  is not established.

## Reproduce

From the repository root (Linux x86-64, rustc 1.95.0; the node binary is only read):

```sh
d=research/work-items/RE-012-i3927-anyhow-display-ref
bash $d/build.sh work/adr1 && bash $d/build.sh work/adr2
python3 -B $d/verify.py --build work/adr1 work/adr2
python3 -B $d/verify.py
(cd $d && sha256sum -c MANIFEST.sha256)
```
