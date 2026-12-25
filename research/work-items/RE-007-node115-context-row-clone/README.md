# Clone of a vector of 96-byte rows of three averages, both copies

- Component: foundation; dependencies: rust-alloc. Issues: #3920 #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `02876e3c73`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (636 bytes, 615 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3da0660` | 318 | main | `alloc (rustc 1.95.0) <Vec<[T; 3]> as Clone>::clone, 96-byte rows of three {f64, f64, NaiveDateTime} parts; first copy, called by the history recorders` |
| `0x5b45200` | 318 | main | `alloc (rustc 1.95.0) <Vec<[T; 3]> as Clone>::clone, 96-byte rows of three {f64, f64, NaiveDateTime} parts; second copy, called by deque clones (0x5b45` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

**What the function does.** `<Vec<[T; 3]> as Clone>::clone` for an element of 96 bytes: allocate the exact capacity, then clone row by row. A row is an array of three
32-byte parts; each part is cloned as 16 bytes and a 12-byte value that goes through a temporary on the stack. 0x3da0660 is called by the three copies of the 300-second history recorder
(0x2bfa920, 0x54df000, 0x54df490) with the row vector at +0x148 of a context. 0x5b45200 is called by two folds that clone a deque of such vectors (0x4fd3220, 0x4fdf070) and by 0x565b440.

**Observed**: sizes, offsets, the order of the copies, call targets. **Inferred**: the type. Two `f64` and a chrono time fit the 16 and 12 bytes; two `u64` give the same code.

**What the source shape shows.**
- The part is `Clone` but not `Copy`, otherwise the rows would be copied with one `memcpy`.
- Its type is generic (here with a `PhantomData` marker). With a type that is not generic, rustc 1.95 folds the derived clone into one copy of the value: 341 bytes instead of 318.
- The three parts are an array. A struct with three fields gives 240 bytes.

**Build devices**: the marker type `Px`; a function pointer to the clone keeps it in the program.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 2 referenced symbols: 1 equal body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-context-row-clone/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-context-row-clone/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
