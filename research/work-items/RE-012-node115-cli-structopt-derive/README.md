# hl-node command line: StructOpt derive in node 115

Issue #3927. Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

A source model of the `hl-node` command line (`probe/`), built with rustc 1.95.0,
structopt 0.3.26 and clap 2.34.0, gives 24 functions that are equal to node 115
outside their PC-relative operands: 61,258 bytes, of which 57,410 are equal as
they stand. This covers the code that the derive writes for the top level, for
the subcommands and for the run options. It is a partial match of the program:
the probe is a small binary with stand-in types, not a rebuild of `hl-node`.

## What the match shows

- structopt and clap are built without default features. There is no suggestion,
  colour or `vec_map` support, and `App` is 0x250 bytes.
- In the subcommands every required argument is positional. Only booleans and
  optional values are `--long` options. `serve-eth-rpc` is an alias of
  `--serve-evm-rpc`.
- The panic `Location`s give file, line and column, and those fix the line layout of
  `node/src/hl_node.rs` from line 21 to line 143. The probe keeps that layout.
- Each subcommand has version `0.1.0`. The top level has the longer build string.

## Windows

Eight windows are new with this packet.

| Component | Functions | Bytes |
| --- | --- | ---: |
| node-runtime | `0x564d700`, `0x564e1a0`, `0x5656bf0`, `0x5654bf0`, `0x561fb30`, `0x15b1290` | 43,598 |
| clap 2.34.0 | `0x4e4ca30` | 375 |
| core, drop of a clap type | `0x5630bd0` | 631 |

The other fifteen were already registered when this packet landed and get no
credit here. The comparison above confirms them from a separate build:
`0x564cce0` and `0x564d390` (first-party); `0x562fbb0`, `0x5640f90`, `0x5b1abe0`,
`0x5b1bab0`, `0x5b20ab0`, `0x5b22180` and `0x5b4d8f0` (exact or differing-callee
copies); `0x1636460`, `0x165ae70`, `0x165b6d0`, `0x165ea30`, `0x165f470` and
`0x16729c0` (another clap rebuild, ids `node115-i3929-p01clap-*`).

## Method

`build.sh` builds the probe four times. Three layouts differ only in the number of
codegen units of one crate, which decides what the compiler inlines: `default`,
`node1` (the `node` crate in one unit) and `clap32` (clap in 32 units). The fourth,
`safe`, names the app `hl-node` on the existing attribute line 18 (line layout kept)
and replaces `hl/src/main.rs` with `safe-main.rs`, which calls
`Args::from_args_safe()` from a never-inlined function whose address is taken. Each
record names the layout it comes from. No single layout gives all 24 functions.

`verify.py` compares whole FDEs. It masks the 4-byte PC-relative operands and then
resolves each one by itself on both sides. `records.json` holds the result:

| Result | Meaning |
| --- | --- |
| `raw` | the function reached is equal in every byte |
| `body` | the function reached is equal outside its own PC-relative operands |
| `name` | the compiled copy of the function differs, but its symbol is the one known for the target address. This is weaker than a body match |
| `constant`, `table`, `jump-table`, `import` | equal constant, relocated constant, switch table or imported symbol |

## Controls

- All 56,602 bit flips tried on the compared bytes are rejected.
- 2,192 resolved destinations were moved by 8 bytes. None is accepted, except 32
  that move between GOT slots `0x64e1d10` and `0x64e1d18`. Both slots hold
  `0x1660100`, so they cannot be told apart.

## Open

- 68 operands are unresolved and marked so in `records.json`. Forty are calls to
  clap `0x1638840` (adding an argument), which has no equal body yet.
- The probe was written from node 115: argument names, help text, order, line
  numbers and the number of error variants were read from the target.
- `base::NodeIp`, `base::Address` and `base::Error` are stand-ins. The crates that define
  them in `hl-node` are not known. `0x15b1290` is filed under node-runtime because
  its only caller is `0x5654bf0`.
- Four larger clap and textwrap functions are not matched: `0x1630c90`,
  `0x1638840`, `0x1648390` and `0x165bcd0`.

## Run

```
bash build.sh OUT_DIR
python3 verify.py --builds OUT_DIR
python3 verify.py
```

`offline.log` is the raw output of the last two commands.

## Added 2026-12-22: 0x2b7b640, StructOpt::from_args_safe

- Observed: 0x2b7b640 (348 B, one caller at 0x2cde533) allocates the 7-byte string
  `hl-node` (0x92a890), calls clap `Parser::with_name` 0x163a4b0, `Args::augment_clap`
  0x564d700, a clap matches call 0x165de90 and `Args::from_clap` 0x564cce0, drops the
  `ArgMatches` (0x2ab8cc0) and returns `Result<Args, clap::Error>` (Err tag 0x10, the
  caller tests it) with the result pointer in RAX.
- The `safe` layout gives a 348-byte body equal outside operands (296 raw-equal, 11/13
  operands resolved; the two drop calls to 0x2ab8cc0 stay open because the compiled
  drop differs). Without the address-taken static the body is 345 bytes and lacks the
  final `mov rax, rbx` (internal fastcc without sret return).
- Inferred: the node calls `Args::from_args_safe()`; the app name is `hl-node` (either
  `name = "hl-node"` or the package name; not distinguishable here). The wrapper
  `hl::args` and its static are build devices, not claims about the node. The window is
  filed under node-runtime (the owner table: its only caller is first-party) with the
  vendored-crates dependency tag, as structopt default trait method.
