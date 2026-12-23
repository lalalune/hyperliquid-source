# The loops that check timeout votes until the first error

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3926, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `80579d9dc7`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,802 bytes, 1,770 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x564c120` | 909 | main-u7 | `<rayon::iter::try_reduce::TryReduceFolder<rayon::iter::ParallelIterator::try_for_each::ok<core::result::Result<(), node115_timeout_verify_folders::Fau` |
| `0x564c4b0` | 893 | main-u7 | `<rayon::iter::try_reduce::TryReduceFolder<rayon::iter::ParallelIterator::try_for_each::ok<core::result::Result<(), node115_timeout_verify_folders::Fau` |

Builds: `main-u7` is `harness/Cargo.toml`, 7 units.

The loops that check one leaf of the timeout votes: `Folder::consume_iter` of `rayon::iter::try_reduce::TryReduceFolder`.

Observed in node #115:

- 0x564c120 (909 bytes) walks a slice of 104-byte entries (a 20-byte signer, then at +0x18 a vote with a round and a 72-byte
  signature); 0x564c4b0 (893 bytes) drains a vector of 16-byte reference pairs. The bridge helpers 0x5b37b70 and 0x5b3bd10
  (RE-002-node115-timeout-verify-jobs) call them.
- Both call 0x5942cc0 (249 bytes) once per entry with the result slot, the closure reference, the signer and the vote. The closure copies
  a 16-byte context, the word at +0x88 of the certificate, the vote's round and the signer into a 0x38-byte box, calls the verifier
  0x57e8bd0 through its GOT slot with payload variant 2 and returns tag 0x2e (`Ok`) or error 9.
- After an error the loops set the shared stop flag with a plain byte store and leave; they read the flag after every entry.

The harness also builds the closure 0x5942cc0 equal to the node. It is not registered here, because
RE-008-node115-consensus-timeout-sig-closure already holds a window for it; the model of the closure follows that packet.

Inferred: all names, the element types and the other 45 error variants. The verifier is an opaque stand-in in a second crate.

Build devices: the unit count; filler functions that make the units of rayon_core::job, rayon_core::registry, rayon::iter::plumbing,
rayon::iter::map, rayon::vec, alloc::collections::linked_list, alloc::raw_vec and the crate root large, so that `try_reduce` shares a unit
with `ParallelIterator::try_for_each::ok` and not with the bridge helper; a second owner of the drop glue of the error enum in that unit.
With another partition LLVM inlines `TryReduceFolder::consume` only after ThinLTO import, and the copies of the state differ.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 4 referenced symbols: 2 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-timeout-verify-folders/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-timeout-verify-folders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
