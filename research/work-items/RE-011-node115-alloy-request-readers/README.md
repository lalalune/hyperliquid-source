# node #115: JSON reader of the alloy log filter (eth_getLogs)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3922.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b13ad67ce2`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (11,831 bytes, 10,829 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26e6df0` | 11,831 | main | `<alloy_rpc_types_eth::filter::Filter as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |

Builds: `main` is `Cargo.toml`, 14 units.

### What the node code shows

`0x26e6df0` (11831 bytes, frame `0x7a8`) reads one `Filter` value from a `serde_json` string reader. Its callers are the
parameter reader of `eth_getLogs` (`0x1f66f60`, two sites) and the stream iterator over `Filter` values (`0x1d6bdb0`).
Observed in the body: the key names `fromBlock`, `toBlock`, `blockHash`, `address`, `topics`, the messages `cannot specify both
blockHash and fromBlock/toBlock, choose one or the other` and `exceeded maximum topics len`, one address set and four
topic sets, and the per-hasher seed of foldhash at 18 places (two constants `0x13198a2e03707344` and
`0xa4093822299f31d0`, thread-local at `fs:-0x578`). The types and names are those of the published crate
(alloy-rpc-types-eth 2.1.1, alloy-primitives 1.6.1, foldhash 0.2.0, serde_json 1.0.152); 2.3.0 has the same source for this reader.

### Harness

`src/main.rs` is the `#[rpc(server, namespace = "eth")]` trait with a stub server that RE-011-i3922-evm-rpc-server-macro and
RE-001-node115-rust-core-p02-state-override use. Build devices:

- One binary crate, as in the state-override packet, whose README compares it with a library and a binary.
- `[profile.release.package.foldhash] codegen-units = 1`, also from that packet. With 16 units the hasher seed stays a call and the body is
  752 bytes shorter.
- 14 codegen units for the crate. Of the counts 9 to 24 only 14 and 23 give this body.
- `impl Keep for Filter`: a second user of `drop_in_place::<std::io::Error>` in the unit of the filter module. Without it LLVM merges that
  glue into the drop glue of `serde_json::Error`, which then is too large to be inlined at `+0x1127`.

Which other function shares the unit in the real build is unknown; the last device only stands for it.

### Verifier

Differences from the template, none of which accepts a fixed byte that differs:

- 36 fields are `R_X86_64_TPOFF32` displacements of `mov rax, fs:[disp32]` and `mov fs:[disp32], reg`. The shared
  `check_tpoff32` lists only the instruction forms of earlier packets and refuses this one, so `verify.py` checks it: same
  instruction bytes on both sides, an empty field in the object, a negative displacement, and one value for every use, bound
  as `tls:-1400`. The registered readers `0x1e24360` and `0x1e24a40` and `Cache::default` (`0x5be62f0`) use the same offset for
  the same variable. The control `thread` shifts one such field and must be rejected. The shared registry check treats these fields as ordinary
  four-byte relocation fields.
- A constant that is read in the middle is bound by its start, and built source paths in panic locations are stored without the directories of the build machine.

`0x2cf1270` is bound to `Error::unknown_field`: the built function equals it including its text `unknown field`; an older record
names that address `unknown_variant`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 49 referenced symbols: 35 equal body; 5 static or table; 5 different body; 2 same length; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<hashbrown::set::HashSet<alloy_primitives::bits::fixed::FixedBytes<32>, alloy_primitives::` | `0x27077d0` | hashbrown (0.12.3,0.14.5,0.15.2,0.16.1) _ZN105_$LT$hashbrown..set..HashSet$LT$T$ (RE-002-node115-hashbrown-thinlto-inserts-link) | same length, 66 fixed bytes differ |
| `<hashbrown::set::HashSet<alloy_primitives::bits::address::Address, alloy_primitives::map::` | `0x2707750` | hashbrown (0.12.3,0.14.5,0.15.2,0.16.1) _ZN105_$LT$hashbrown..set..HashSet$LT$T$ (RE-002-node115-hashbrown-thinlto-inserts-link) | same length, 65 fixed bytes differ |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::error` | `0x1d77b20` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$5error17hffb90492f3ae96ceE (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 71 in the node |
| `<alloc::vec::Vec<alloy_primitives::bits::fixed::FixedBytes<32>> as alloc::vec::spec_from_i` | `0x23683f0` | alloc (rustc-1.95.0-sysroot) _ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc (RE-002-node115-rawvec-neighbors-link) | different body: 566 bytes built, 576 in the node |
| `<alloc::vec::Vec<alloy_primitives::bits::address::Address> as alloc::vec::spec_from_iter::` | `0x2359e10` | alloc (rustc-1.95.0-sysroot) _ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc (RE-002-node115-rawvec-neighbors-link) | different body: 557 bytes built, 563 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`alloy-rpc-types-eth/src/filter.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-alloy-request-readers/Cargo.toml
python3 -B research/work-items/RE-011-node115-alloy-request-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
