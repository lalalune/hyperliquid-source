# The 300-second history recorder, third copy: the window is a constant

- Component: dex-registry; dependencies: none. Issues: #3920 #3908.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `4136e525b3`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,074 bytes, 992 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2bfa920` | 1,074 | main | `dex-registry: after the 0x2bf2ed0 check, append the block time and a clone of the first context row list (+0x148) to a history deque and drop entries ` |

Builds: `main` is `harness/l1/Cargo.toml`, units as in its profile.

**What the function does.** 0x2bfa920 is the third copy of the recorder of RE-004-i3908-p02n-history-window (0x54df000 and 0x54df490). It runs the check
0x2bf2ed0 with a constant `false` and returns its error unchanged. Otherwise it takes the first context of the `Vec` at state +0x7c0 (`unwrap` of
`ok_or(error 0x156)`, `l1/src/dex_registry/clearinghouses.rs:11:29`), pushes the block time (state +0x60) and a clone of the context's row `Vec` (+0x148) on the deque at +0x3d78, and pops
entries from the front while more than 100 remain and the front time plus 300 s lies before the block time. It returns the list of the check. Callers: 0x2830710 and 0x2bdf8f0.

**How it differs from the other two copies.** They call the conversion of an `f64` number of seconds (0x15ed960) and cap the result. This copy adds a constant: 300 s and 0 ns go
straight into chrono's addition. The other instructions, the saturating fallback at 0x4679d0 included, are those of 0x54df000. The state is the short layout.

**Harness.** The harness of RE-004-i3908-p02n-history-window with one change: the sum takes whole seconds (`after(time, 300)` in the crate `harness/base`) instead of an `f64`,
so that LLVM can fold the conversion. That shows only that the conversion was folded in this copy. Whether the node's source has a number of seconds as `f64` here too, as is likely
for the same function, cannot be seen.

**Inferred**: all names. **Stand-ins**: the check, the context and state padding, the leg fields and the error enum (sizes and offsets observed), as in the first packet.
The row clone 0x3da0660 is called but not matched here.

**Build devices**: `#[inline(never)]` on the recorder and the check; a second caller of the check with another flag; the deque type and its `push` in an upstream crate; 256 requested
codegen units for the recorder's crate, as in the first packet.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 6 equal body; 3 different body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<hl_i3908_p02n_bin::events::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 273 bytes built, 842 in the node |
| `<hl_i3908_p02n_bin::events::State<hl_i3908_p02n_bin::events::A1>>::check` | `0x2bf2ed0` | nothing | different body: 91 bytes built, 23556 in the node |
| `<alloc::vec::Vec<hl_i3908_p02n_l1::Snap> as core::clone::Clone>::clone` | `0x3da0660` | nothing | different body: 341 bytes built, 318 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-history-recorder-constant-window/harness/l1/Cargo.toml
python3 -B research/work-items/RE-007-node115-history-recorder-constant-window/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
