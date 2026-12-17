# RE-012: Reconstruct root and command version labels

Component: node-runtime. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The reconstructed executable printed `hl-node 0.1.0` for every version
request. The target publishes a build stamp on the root application and a
separate version on each declared command. Both are reachable by `--version`
and `-V` on the canonical `hl-node` invocation.

## Static evidence

The [CLI config packet](../RE-012-cli-config-115/CONTRACT.md) identifies the
root application builder, and the [factory packet](../RE-012-node115-cli-command-factory/README.md)
identifies all fourteen command declarations and their version. This packet
connects those values to the two actual option dispatches and the formatter.
All addresses are linked ELF virtual addresses.

- The initializer at `0x163a4e6` clears App+0xa0. The root builder at
  `0x564de78..0x564de91` writes the 84-byte label at `0x92a8d9` to the
  pointer/length fields App+0x90/+0x98. The child factory reuses a five-byte
  label from `0x92acb8` for those fields. For the L4 command, the store and
  append are at `0x5651bd8..0x5651c05`.
- The long-option parser call at `0x1631e19` resolves via slot `0x64e1c78`
  to `0x16382c0`. It matches `version` at `0x1638315` and calls
  `0x1639750` with marker 1. The short option is allocated the character
  `V` at `0x1637ea5`, checked at `0x16304bb`, and calls the same
  formatter at `0x16304e4` with marker 0. Marker 1 prefers an available
  App+0xa0 version; marker 0 prefers App+0x90. With no separate long
  version set, each loads the pointer/length pair at App+0x90/+0x98.
- The selected-command arm passes the parent bin-name, a conditional ASCII
  space and the child name to its string formatter at `0x1633dd0`. The
  resulting owned name replaces the child's App+0x38 triple before the
  recursive parse at `0x1633e56`. The version formatter converts its
  spaces to hyphens. Its scalar replacement at `0x1639dd6..0x1639dde`
  chooses byte `0x2d` for `0x20`, and the qualified name and version
  pass to the writer at `0x1639eb6`. The plain-root name and version use
  the same format descriptor at `0x444a44`, whose intervening literal
  is one ASCII space.

## Reproduce

From the repository root with the pinned artifact available:

```sh
python3 -B research/work-items/RE-012-node115-cli-version-labels/verify.py
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test command_version --test command_help --test cli_and_workspace
```

GNU objdump 2.47.20260726 with `-d -Mintel --insn-width=16` produced the
selected excerpts in `version.objdump.txt`. The Python 3.14.7 verifier
reads the captured ELF as data, checking the label bytes, binding and name
replacement. It independently rejects a changed stamp byte and an altered
hyphen operand in copied data.

Both version tests failed on the base using the local Rust 1.95.0 arm64
build. The root actually printed `hl-node 0.1.0` and the selected command
returned that same root line. The corrected executable uses the existing
native build-stamp constant and retains the selected command until it renders
the line. The tests compare root and all fourteen child responses for both
spellings and check stdout, stderr and process status.

The stamp names the captured target. It does not establish the identity of
the locally compiled executable. This change models the canonical
`hl-node` invocation and preserves the reconstructed CLI's line termination.
Arbitrary executable names and byte-for-byte comparison of native console
output remain open. No captured execution, emulation or gate update is used.
