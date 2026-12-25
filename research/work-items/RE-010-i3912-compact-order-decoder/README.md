# RE-010 #3912: compact order action body, node #115 `0x36ac420`

- Component ID: `action-wire`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; inference for source, names and the stand-in error enum
- Scope: one function, `0x36ac420..0x36acb02` (1,762 B). Addresses are virtual addresses.
  No progress gate is requested.

`0x36ac420` reads selector 1 of the signed action (called only by `0x38d96c0`): u32 grouping, builder kind,
then order rows to the end of the input. Its behaviour was already implemented in `src/action-wire/src/user/body.rs`
and compared under emulation in `RE-010-i3912-signed-action-body-forms`. This packet adds a byte-identical rebuild.

## Result

| Function | Size | Raw equal | Equal outside relocations | Relocations | CFI | LSDA |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x36ac420` | 1,762 | 1,687 | 1,674 / 1,674 | 22 / 22 destinations as expected | equal | 5 call-site rows equal |

The same build also contains the row decoder `0x3be5340` (1,004 B, 948/948 fixed bytes, CFI equal), which
`0x36ac420` calls directly. That window is registered by `RE-010-node115-agy-wire-compact-decoders`, whose row source
is used here; it is not counted again.

## What decided the match

| Source or build fact | Evidence |
| --- | --- |
| Dropping the error enum may unwind | The node's call-site table gives landing pads to the error drops at `+0x2dd`, `+0x5cb` and `+0x5e8`. With only `String`, `Vec` and plain payloads LLVM infers `nounwind`, and the body has another size. One boxed trait object among the payloads gives the node's table and code. Which tag of the node holds such a payload is not known |
| Grouping is decoded in another codegen unit | Its error drop calls `0x42320d0`; all ten other error drops call `0x36dae30`. Decoded inside the body's own unit, the function has another size |
| The row decoder is a module of its own in the same crate | Direct call, while its own length checks remain. In the caller's unit LLVM uses the known row length (at least 21) and shrinks it to 823 B |
| A priority above 100,000,000 builds tag 0xb6 and replaces it with 0xb5 | The 0xb6 value is constructed and dropped at `+0x17c` before 0xb5 is written |

A row length helper outside the loop gives 1,770 B; the length is computed inline here.

## Reproduce

Working directory: repository root. rustc 1.95.0, LLVM 22.1.2, `opt-level = 3`, `overflow-checks`, ThinLTO,
16 codegen units (`probe/Cargo.toml`). No crates outside `probe/`. Nothing from the node is executed.

```sh
P=research/work-items/RE-010-i3912-compact-order-decoder
python3 -B $P/verify.py --check      # committed body against the node
python3 -B $P/verify.py --rebuild    # two offline builds and five source controls
cargo +1.95.0 test --offline --locked --manifest-path $P/probe/Cargo.toml -p order
```

Output is in `offline.log`. `--check` flips every fixed byte, drops every relocation and shifts the window by one byte
both ways; `--rebuild` changes the source in five ways. Each control must fail to match, and does.

## Limits

- Type, field and function names, and the split into crates, are inferred. The error enum is a stand-in with the node's
  size, alignment and tag numbers.
- Destinations are compared as addresses; the bodies behind them are not rebuilt here.
- Next question: which other rows of the action-wire inventory that keep an error enum alive across a call miss only
  because their stand-in error cannot unwind.
