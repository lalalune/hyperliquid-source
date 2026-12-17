# RE-009 · State data-path builder `0x38dbd80`

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` (issue #3923). The bounded question was whether independent Rust reproduces the function that the
restore loader `0x3c12800` calls at `0x3c12877` with `&"abci_state"` to build the file path of a saved state.

| Function | #115 half-open FDE | Bytes | Equal before relocation | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| State data path | `0x38dbd80..0x38dbee1` | 353 | 294 / 353 | 293 / 293 | 15 |

The body is relocation-qualified, not raw-equal. It is registered as one first-party window (353 bytes).
No gate in `research/progress.json` changes.

## Observations (static)

* The function first forces a `LazyLock` static at `0x64f06c0` (GOT `0x64e0918`): `Once` state at `+0x50`, slow
  path through `Once::call` (`0x5c87d50`) with closure vtable `0x646ea50` whose `call_once` is `0x38df5d0`
  (registered `rust-std` window `node115-rsc-38df5d0`). That closure calls the stored `fn` pointer and copies a
  `0x50`-byte value into the static.
* It compares the `&str` behind its argument with the 10 bytes `abci_state` and selects `rmp` (`0x7a15e5`) on equality,
  otherwise `json` (`0x459f60`).
* It formats twice through `alloc::fmt::format_inner` (`0x141e3a0`): template `0x43d024` (`{}.{}`, tag and
  extension through `<&T as Display>::fmt` `0x46dd7f0`), then template `0x44f615` (`{}/hyperliquid_data/{}`,
  static field `+0x18` and the first result through `<String as Display>::fmt` `0x37be6f0`). It returns the second
  `String` and frees the first with `_rjem_sdallocx(ptr, cap, 0)`. The landing pad frees it and resumes.

## Inferences and model

* [lib.rs](probe/src/lib.rs) models the call as `data_path(tag: &&str) -> String` returning
  `format!("{}/hyperliquid_data/{}", ENV.home, format!("{}.{}", tag, ext))`. Saved ABCI state is therefore
  `<base>/hyperliquid_data/abci_state.rmp`. Every other tag gets `.json`.
* The static value is a `repr(C)` stand-in of `0x50` bytes with a `String` at `+0x18`. The field at `+0x18` is printed
  with `Display` as the base directory; calling it `home` is an inference. The other words, the real type and its
  initializer are not established.
* Development steps that the script does not recheck: passing `tag` instead of `*tag` to the first `format!` stored
  an extra pointer (`0x58`-byte frame). Without `repr(C)` rustc placed the `String` at `+0`. Forcing the static after
  the comparison changed the order; the native forces it first.

## Not established

* The name of the function, its other callers and the native type and initializer of the static.
* Unwind tables (LSDA and FDE contents). Only function bytes and relocation destinations are compared.

## Method and normalization

The script builds the probe with rustc 1.95.0, `-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1`, with
`tikv-jemallocator` 0.6.0 as the global allocator, and emits one ET_REL object. The original build flags are unknown.
It requires the pinned digest, the real `.text` FDE extent and a whole `STT_FUNC` section. Only four-byte PC32,
PLT32 and GOTPCREL displacements at the decoded native operand offsets (addend -4) are excluded. Every destination is
read back from the ELF: GOT slots by `R_X86_64_RELATIVE`, template and extension bytes against both the ELF and the
local object, the closure vtable header and slot, the `Location` line and column, and the two `Display` targets by
their registered windows. It also rejects an opcode mutation, detects a displacement mutation by destination
readback and checks the loader call site.

## Reproduction

Run from the repository root with the cached locked crates (`cargo fetch` once), Python with Capstone 5.0.7 and rustc 1.95.0.
No captured executable is launched. Output directories are disposable.

```sh
p=research/work-items/RE-009-node115-abci-state-data-path
CARGO_NET_OFFLINE=true python3 -B "$p/path.py" --out work/abci-path-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline.log](offline.log). [compiled.json](compiled.json) keeps the comparison, relocation records and
bindings. [bodies.bin](bodies.bin) is the local body.
