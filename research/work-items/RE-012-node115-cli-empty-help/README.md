# RE-012: Show root help when the subcommand is missing

Component: node-runtime. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

An empty invocation or one containing only a valid `--chain` leaves the
command unselected. Node #115 renders root help for that condition and returns
it in a diagnostic. The reconstructed process previously returned a single
error line directing users to run help separately.

## Static evidence

All coordinates are linked ELF virtual addresses. The root constructor
(`0x564d700..0x564df8c`) sets bit 7 at app offset `+0x1e8` after the command
factory returns. The parser (`0x1630c90..0x16352c2`) retains the address at
`0x16310a3`. At argument exhaustion `0x1631177` reaches the no-selection
path at `0x1632f83`. With no selected child, the clear result of setting
index 28 leads from `0x1632fcd` to `0x1633394`.
The call at `0x163339e` requests setting index 26 through slot
`0x64e1b98` to `0x166abb0`. The signed relative table at `0x46d124`
selects `0x166acc7` for index 26. That case returns precisely bit 7.

The set path initializes an empty string and calls the help renderer
(`0x16462d0..0x1648200`) at `0x16333f0` with the root app. It packages
the rendered text with kind `0x0c` at `0x16349b6`. The entry caller
(`0x2ae41e0..0x2ae6d66`) distinguishes this from kinds `0x0f` and
`0x10`, which take its success exit path. Kind `0x0c` follows the
diagnostic path to the call at `0x2ae62f9`.

The addresses of the root and parser boundaries build on
[the prior CLI config packet](../RE-012-cli-config-115/CONTRACT.md) and
[the parser caller packet](../RE-005-node115-chain-origin-writers/README.md).
[#7784](https://github.com/lalalune/hyperliquid-source/pull/7784) handles
explicit help, and [#7472](https://github.com/lalalune/hyperliquid-source/pull/7472)
covers a selected command with a missing chain. Both are distinct from this
control path.

## Reproduce

From the repository root with pinned artifacts present:

```sh
python3 -B research/work-items/RE-012-node115-cli-empty-help/verify.py
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test command_help
```

GNU objdump 2.47.20260726 with `-d -Mintel --insn-width=16` produced the
retained excerpts, each bounded to the shown instruction range. Python 3.14.7
rechecked the bytes, relative call bindings and indexed setting case against the
authenticated ELF. Flipping the table displacement or diagnostic kind in
copied bytes fails the relevant check. Captured bytes were only read.

The integration test uses the reconstructed Mach-O arm64 executable compiled
from Rust 1.95.0 with its locked dependencies. Both missing-command cases
originally returned code 2 and a 39-byte diagnostic on stderr. With the
change, each returns code 2 and emits the same root help text as `--help`
on stderr. Explicit root and command help still succeed on stdout. The same
test file produced 3 passes and 1 failure before the change and 4 passes
afterward.

The reconstruction retains its current exit code 2 and uses its own root help
text. This packet establishes the native renderer selection and diagnostic
routing. Exact target output typography, panic presentation and resulting OS
status remain open. No component gate or native byte-match count changes.
