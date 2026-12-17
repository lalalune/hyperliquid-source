# Drop glue and one lazy-static accessor from the node-runtime code ranges (node #115)

22 windows, 2,449 bytes, from 13 compiled functions. Issue #3927.

Target: Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Owner | Bytes | Functions |
|---|---:|---|
| node-runtime | 510 | `f62`, `q193` drop glue |
| exchange | 876 | `c33`, `b31`, `d36`, `e42`, `k109` drop glue; `o187` lazy-static accessor |
| info-api | 204 | `i102`: drop of a `Vec` whose 0xa0-byte elements hold six `String`s |
| foundation, dependency `rust-core` | 859 | `r291`, `r291-stage`, `r291-cell`, `p188`: core drop glue for tokio task types |

## Method

`harness/` is Rust built with rustc 1.95.0, opt-level 3, overflow checks, thin LTO and
jemalloc. The templates sit in two library crates: `nr` with 256 codegen units and `one`
with a single unit. The unit count changes block order and the form of capacity checks;
each function is taken from the crate whose output matches.

`verify.py` builds the harness, takes each function from the symbol table, zeroes its
relocation fields and compares it with #115 through `tools/byte_progress.py`. All bytes
outside relocation fields are equal in all 22 windows. Each extent is one `.eh_frame` FDE.

## What is not shown

- The 356 relocation-field bytes in `placed.bin` are filled with destinations decoded from
  #115 itself. They are not independent evidence. The verifier checks that within a copy
  one compiled referent always has one destination and that two referents never share one;
  `records.json` lists each destination and the registered window that starts there, if any.
- Type and field names are ours. Many callees are opaque stand-ins for the drop glue of a
  type that has not been reconstructed, so a window fixes the layout offsets, tags and
  order of drops that its own code touches, not the full type.
- `r291-cell` (0x2ab55e0) calls the stage glue at 0x2ab1fe0. That body performs the same
  steps as `r291-stage` (0x2ab1c00) in a different block order and is not matched here.
- `o187` reads a `LazyLock` at 0x64f01c0 whose payload is 24 bytes. The initializer at
  0x1568de0 is not reconstructed.

Ownership comes from the panic locations of the direct and indirect callers: `node.rs` and
`aux.rs` for node-runtime; the `exchange/`
implementation files, `books.rs`, `qtys.rs`, `spot_meta.rs` and `user_outcome.rs` for
exchange; `info_server` and `abci_state_info_handler.rs` for info-api. These are inferences
about the calling code, since the functions carry no names.

## Reproduce

    python3 verify.py --self-test      # committed files against the target, no build
    python3 verify.py                  # build once and compare
    python3 verify.py --double-build   # two clean builds must give identical bodies

`offline.log` is the raw output of the last two modes and the self-test.
