# revm 41.0.0 CALL, CALLCODE, DELEGATECALL and STATICCALL handlers whose gas helper lives in another crate

- Component: foundation; dependencies: vendored-crates. Issues: #11389 #3918.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a1f4da1399`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 11 complete functions of the node (11,098 bytes, 10,468 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2999b00` | 875 | shared | `revm-interpreter 41.0.0 instructions::contract::call: DELEGATECALL, opcode 0xf4 of table 0x6441f00` |
| `0x2999e70` | 849 | shared | `revm-interpreter 41.0.0 instructions::contract::call: STATICCALL, opcode 0xfa of table 0x6441f00` |
| `0x299a1d0` | 937 | shared | `revm-interpreter 41.0.0 instructions::contract::call: CALLCODE, opcode 0xf2 of table 0x6441f00` |
| `0x299a580` | 875 | shared | `revm-interpreter 41.0.0 instructions::contract::call: DELEGATECALL, opcode 0xf4 of table 0x6441210` |
| `0x299a8f0` | 931 | shared | `revm-interpreter 41.0.0 instructions::contract::call: CALL, opcode 0xf1 of table 0x6441210` |
| `0x299aca0` | 937 | shared | `revm-interpreter 41.0.0 instructions::contract::call: CALLCODE, opcode 0xf2 of table 0x6441210` |
| `0x299b050` | 931 | shared | `revm-interpreter 41.0.0 instructions::contract::call: CALL, opcode 0xf1 of table 0x6441f00` |
| `0x299b400` | 849 | shared | `revm-interpreter 41.0.0 instructions::contract::call: STATICCALL, opcode 0xfa of table 0x6441210` |
| `0x2a6bc40` | 1,822 | precompile | `revm-handler 41.0.0 <EthPrecompiles as PrecompileProvider<CTX>>::run` |
| `0x2b92c10` | 1,046 | validate | `revm-handler 41.0.0 validation::validate_env` |
| `0x443c1c0` | 1,046 | validate | `revm-handler 41.0.0 validation::validate_env` |

Builds: `shared` is `harness/Cargo.toml`, units as in its profile; `validate` is `harness/Cargo.toml`, units as in its profile; `precompile` is `harness/Cargo.toml`, units as in its profile.

## What the node code shows

- The node has five EVM opcode tables of 256 function pointers: 0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60 and 0x649eea0. The eight handlers registered here are the
  entries 0xf1, 0xf2, 0xf4 and 0xfa of the first two (the table base is the slot address minus eight times the opcode).
- All eight call `call_helpers::load_acc_and_calc_gas` through a relocated slot, and the callee lies in the text region of another crate: 0x4335cf0 for the table
  0x6441f00, 0x546c330 for the table 0x6441210. After the call they load the interpreter pointer again from the stack copy of the context (`mov r12, [rsp+0x10]`), so
  the compiler knew nothing about the callee. The handlers of the tables 0x6485ef8 and 0x649eea0 call the same instance 0x4335cf0.
- `load_acc_and_calc_gas` and `resize_memory_cold` (0x45244c0, one instance for all five tables) are the generic functions of these handlers that revm marks
  `#[inline(never)]`. `call` itself is not marked and exists once per crate. This is the default rule of rustc 1.95.0: an `#[inline(never)]` generic that an upstream
  crate already compiled is linked, not compiled again. No `-Zshare-generics` is needed.

## The harness

Seven small crates around the unmodified crates.io sources of revm 41.0.0. `hosts` names three host types that differ only in the error type of an in-memory database.
`base` grows the interpreter memory, `cb` uses the hosts E1 and E2, `cd` E1, `ce` E3 and `ca` E1 and E3, in the order in which the node's crates depend on each
other. Each crate names the crates below it with `extern crate`; without that line rustc does not load them and compiles private copies of the helpers, and the handlers
come out 24 bytes shorter.

Build devices, which say nothing about the node's own calls: the cargo features (which crate runs transactions with commit, without commit or under an inspector, and
which holds a plain opcode table) and the unit count of each crate were found by a search (`shared`, `validate` and `precompile` in cases.json). The database types
are stand-ins: the node's are its own. The handlers of the table 0x6441210 are compared with the same compiled instances as those of 0x6441f00; only the bound helper differs.
ruint is 1.21.1 and alloy-primitives 1.5.2 here; the node's panic locations fit ruint 1.20.0 and alloy-primitives 1.6.0 to 1.8.1.

## Open

CREATE and CREATE2 (0x299bea0, 0x299b760, 0x4338c10, 0x4339270, 0x4f07ae0, 0x4f07460) come out with the node's length, but test the SHANGHAI fork with `cmp 0xa; jb` where the node
has `cmp 9; jbe`, and two cold blocks are swapped. The optimized IR has the same compare in both forms; instruction selection inverts it when the block of the taken side
follows directly, so the block order inside the node's function differs.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 22 referenced symbols: 14 equal body; 3 different body; 2 not compiled by this harness; 1 static or table; 1 same length; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `revm_handler::precompile_provider::precompile_output_to_interpreter_result` | `0x5be6a80` | revm-handler (20.0.3) _ZN12revm_handler19precompile_provider39precompile_output_ (RE-002-node115-thinlto-external-slots-link) | different body: 743 bytes built, 732 in the node |
| `revm_precompile::Precompiles::get` | `0x2a6c360` | exact copy of node115-i3929-dw4-38992a0; every callee and data referent is equiv (RE-001-node115-exact-copy-registration) | same length, 44 fixed bytes differ |
| `revm_interpreter::instructions::contract::call_helpers::load_acc_and_calc_gas` | `0x4335cf0` | revm-interpreter (41.0.0) _ZN16revm_interpreter12instructions8contract12call_hel (RE-002-i11389-revm-rand) | different body: 1951 bytes built, 2160 in the node |
| `revm_interpreter::instructions::contract::call_helpers::load_acc_and_calc_gas` | `0x546c330` | revm-interpreter (41.0.0) _ZN16revm_interpreter12instructions8contract12call_hel (RE-002-i11389-revm-rand) | different body: 1951 bytes built, 2160 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`revm-context-interface/src/local.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-revm-shared-call-helper/harness/Cargo.toml
python3 -B research/work-items/RE-002-i11389-revm-shared-call-helper/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
