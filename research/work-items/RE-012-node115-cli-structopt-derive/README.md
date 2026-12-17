# hl-node command line: StructOpt derive in node 115

Issue #3927. Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

A source model of the `hl-node` command line (`probe/`), built with rustc 1.95.0,
structopt 0.3.26 and clap 2.34.0, gives 23 functions that are equal to node 115
outside their PC-relative operands: 60,910 bytes, of which 57,114 are equal as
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

`build.sh` builds the probe three times. The layouts differ only in the number of
codegen units of one crate, which decides what the compiler inlines: `default`,
`node1` (the `node` crate in one unit) and `clap32` (clap in 32 units). Each record
names the layout it comes from. No single layout gives all 23 functions.

`verify.py` compares whole FDEs. It masks the 4-byte PC-relative operands and then
resolves each one by itself on both sides. `records.json` holds the result:

| Result | Meaning |
| --- | --- |
| `raw` | the function reached is equal in every byte |
| `body` | the function reached is equal outside its own PC-relative operands |
| `name` | the compiled copy of the function differs, but its symbol is the one known for the target address. This is weaker than a body match |
| `constant`, `table`, `jump-table`, `import` | equal constant, relocated constant, switch table or imported symbol |

## Controls

- All 56,306 bit flips tried on the compared bytes are rejected.
- 2,170 resolved destinations were moved by 8 bytes. None is accepted, except 32
  that move between GOT slots `0x64e1d10` and `0x64e1d18`. Both slots hold
  `0x1660100`, so they cannot be told apart.

## Open

- 66 operands are unresolved and marked so in `records.json`. Forty are calls to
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
