# RE-001 #3906 | When a display flag follows a pending chain

Component node-runtime, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `25c4cda6f870a10abfeeb7529f7cd6c45726cfc9`. The negative run used
`e47aa0af5a1801935884e26b81d24475b10f8046` with identical CLI sources. Independent MIT changes
in src/hl-node/src/cli.rs and src/hl-node/tests/root_chain.rs.

## Evidence

Change types: non-ui

Proof of change: `--chain -V run-validator` previously sent "-V" to chain
validation. The root version action now wins before command selection.
`--chain=-V run-validator` still fails chain validation. Neither selects
a default network. With a child already selected, the child owns the action.

Runtime logs: before.log and after.log retain the parser test output from
the first test executable onward, input hashes, versions, command and exit.
target.log contains selected linked ELF VAs and original bytes, enclosing
unwind ranges, relative slots and settings table entries. Symbol annotations
are omitted. No bytes were masked.

## Observations

* Following [entry dispatch](../../RE-012-node115-cli-execution-dispatch/README.md),
  0x2cd83a2 and 0x2ae1a47 lead to the executor. Its calls at 0x2ae42dc,
  0x2ae42f5 and 0x2ae430b resolve to 0x163a4b0, 0x564d700 and 0x165de90.
  The latter calls 0x165dfb0, which calls 0x1630c90 at 0x165e26b.
* App+0x1e8 starts at 0x1020700. The root adds 0x80 at 0x564de4b.
  In target.log each table row gives entry VA, raw displacement, index,
  case VA, bit and initial root value. The signed table at 0x46d124
  selects clear bits for indices 2, 3, 14, 16 and 37 and set bits for
  33 and 34. Index 26 selects bit 7 for the [missing-command help
  diagnostic](../../RE-012-node115-cli-empty-help/README.md). Explicit
  display requests take an earlier path. The setup call at 0x1631089
  resolves to 0x1637ae0. With the default unoccupied short names, stores
  at 0x1637c35 and 0x1637ea5 assign h and V at +0x248/+0x24c.
* Chain (0x425) and replica-cmds-style (0x424) both lack 0x2000
  and 0x1000. The [pending option path](../../RE-012-startup-output-settings-115/pending-run-values/README.md)
  returns tag 1 at 0x163a37a. The next token reaches 0x162c890 via
  0x16311e3. With local +0xc zero, the single-dash test for length
  at least two branches from 0x162ce2d to the XOR at 0x162ce51.
  Double dash with length above two reaches that XOR via 0x162ce4f.
  Both yield one and bypass value consumption at 0x1631290.
* 0x163180c selects the short parser. Its comparisons at 0x163048a
  and 0x16304bb use those short names. Long lookup splits at the first
  equals sign (0x1631b16), saves the suffix separately and sets R15 to
  the name length. On flag match 0x1631e19 passes R14/R15 as RDX/RCX
  to 0x16382c0. Thus even `--version=false` reaches the version check.
  Both paths call help via 0x64e1c48 or version at 0x1639750. The
  non-sentinel results at 0x1631843 and 0x1631e31 bypass 0x16343d1.
  The same scanner recurs at 0x1633e56. See the [root scope](../root-chain-scope/README.md)
  and [version labels](../README.md) for the command boundary and labels.

## Reproduce

Linux x86-64, GNU binutils 2.42, Python 3.12.3, Cargo/rustc +stable
1.97.1, locked debug defaults. From repository root with make index
and make fde-index outputs present, run the commands below. For the
negative run apply just the root_chain.rs test diff to the base first.

    p=research/work-items/RE-012-node115-cli-version-labels/pending-chain
    python3 -B "$p/replay.py" | diff - "$p/target.log"
    python3 -B "$p/../verify.py"
    cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir work/3906/target --test root_chain --test root_chain_scope --test pending_child --test pending_run_values --test writer_switch_suffix --test child_switches -- --test-threads=1

Test results: base stopped after 10 passes and three failures (exit 101).
Patched parser passed 17/17. The parent verifier passed both corruption
controls. Near-name, attached-value and missing-command controls preserve
local error categories. The test harness called only reconstructed parsers.
No captured execution, service launch, build identity, full helper closure
or gate claim. The secondary runtime parser has no display actions and is
unchanged. Short clusters, standalone --, other pending root options and
exact diagnostic rendering remain open. Next trace a second --chain while
the first still lacks a value.
