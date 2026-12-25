# RE-002 #11389: MessagePack writer of the alloy block header, copy with the key `extraData` built into its field writer (0x432adb0, 0x43cb2a0)

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `13eca73a14`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,434 bytes, 1,253 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x432adb0` | 1,178 | sums | `<alloy_consensus::block::header::Header as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::Fallibl` |
| `0x43cb2a0` | 256 | plain | `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::DefaultConfig> as serde_core::ser::SerializeStruct>::serialize` |

Builds: `sums` is `harness/Cargo.toml`, 2 units, flags `['--cfg=sums']`; `plain` is `harness/Cargo.toml`, 2 units.

Observed:

- `0x432adb0` (1,178 B) writes the 23 header keys (`parentHash`, `sha3Uncles`, `miner`, ... `slotNumber`) with their values, or an array without keys when the serializer flag at +0xb is off. Optional values are left out, so the length is counted first.
- `0x43cb2a0` (256 B) writes one field; its only caller is `0x432adb0` (+0x2c8) and the key text `extraData` (9 bytes) is part of its body. It writes the bytes as hex text (`0x4592490`) or as a byte string (`0x4199e30`), depending on the flag at +0xa.
- The registered copies `0x5ae0e20` and `0x22daf00` of the header writer pass the key `extraData` in registers and are 12 bytes longer.

Inferred: the Rust types are those of alloy-consensus 2.1.1, alloy-primitives 1.7.3, const-hex 1.14.0, rmp 0.8.14 and rmp-serde 1.3.0. With const-hex 1.20.0 the 20-byte and 32-byte writers become so small that LLVM inlines them into the header writer; with 1.14.0 they stay calls, as in the node.

Build devices (not claims about the node): two builds of one crate, both at 2 codegen units. Build `sums` (cfg `sums`) adds a second record method on `Header`; rustc puts it into the unit of the header writer, so `serialize_field::<U256>` has several keys there and keeps the key as an argument. Build `plain` has no such method. `Raw` and `Lists` give `serialize_bytes` and `write_bin_len` more users. The allocator binding crate `jem` only declares the allocator symbols.

Not claimed: the target of a call beyond the recorded bindings, and which first-party record contains the header (callers `0x415aaa0`, `0x44eeea0`).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 23 referenced symbols: 13 different body; 9 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_map_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d4f6d0` | rmp (0.8.14) _ZN3rmp6encode13write_map_len17h8464fda1c6e33653E (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 713 in the node |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d50270` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h42b4935287cec36eE (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 713 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x41c6110` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h20278b576b88f0fbE (RE-002-node115-rmp-encode-link) | different body: 1112 bytes built, 1270 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cc2d0` | same compiled body as node115-abci-i3923-w1-serfield-2ce8ce0, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 505 bytes built, 86 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cc330` | rmp_serde 1.3.0 _ZN93_$LT$rmp_serde..encode..Compound$LT$W$C$C$GT$$u20$as$u20$se (RE-002-node115-deps-wave-codec) | different body: 508 bytes built, 92 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cb2a0` | nothing | different body: 549 bytes built, 256 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cb780` | same compiled body as node115-abci-i3923-w1-serfield-2ce8fe0, but 3 of 3 callee/ (RE-001-node115-exact-copy-registration) | different body: 374 bytes built, 92 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cc450` | same compiled body as node115-i3920-hip3-serde5-44f9180, but 2 of 3 callee/data  (RE-001-node115-exact-copy-registration) | different body: 309 bytes built, 92 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cc130` | same compiled body as node115-deps-wave-alloy-serde-4e0f510, but 3 of 3 callee/d (RE-001-node115-exact-copy-registration) | different body: 309 bytes built, 92 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43cbb90` | same compiled body as node115-i3920-hip3-serde5-44f9180, but 2 of 3 callee/data  (RE-001-node115-exact-copy-registration) | different body: 309 bytes built, 92 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x43ccbe0` | rmp_serde 1.3.0 _ZN93_$LT$rmp_serde..encode..Compound$LT$W$C$C$GT$$u20$as$u20$se (RE-002-node115-deps-wave-alloy-serde) | different body: 309 bytes built, 92 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x4199e30` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-002-node115-thinlto-external-slots-link) | different body: 321 bytes built, 332 in the node |
| `_rjem_je_sdallocx` | `0x635de30` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rje (RE-002-node115-jemalloc-source-link) | different body: 6 bytes built, 165 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-header-rmp-single-user/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-header-rmp-single-user/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
