# RE-012 #3927 | Unknown root option after a pending chain

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `59ce1f8d3e35a898ef38b0b70856a28b1500f8e6`. Independent MIT change to
`src/hl-node/src/cli.rs` and its `tests/root_chain.rs` parser tests.

## Evidence

The frontend consumed `--serve-info` as a chain value in
`--chain --serve-info run-non-validator --help`, then returned child help.
The root lookup miss now wins. In `--chain=--serve-info` the suffix stays
a value. A later child display action can still precede its validation.

* The [pending chain](../../../RE-012-node115-cli-version-labels/pending-chain/README.md)
  has settings 0x425 at 0x564d9d3. With no attached value the parser gets
  tag 1 at 0x163a37a. On the ordinary settings path with local +0xc zero,
  two leading dashes and length above two reach 0x162ce4f. XOR at
  0x162ce51 returns one. The branch at 0x1631290 skips value consumption.
* Root long lookup at 0x16317ed splits off a suffix at 0x1631b16.
  The [root builder](../../../RE-012-cli-config-115/README.md) binds chain.
  Automatic help and version names appear at 0x1637cda and 0x1637f59.
  No name in the negative cases matches these three. A child run switch
  is absent at the root. The option and flag scans exhaust at 0x1631bcc
  and 0x1631d6c. Settings indices 2 and 38 select clear bits 18 and 35.
* As in the [run lookup](../../../RE-012-node115-cli-common-settings/run-unknown/README.md),
  the UTF-8 miss reaches 0x1635940 through 0x64e1c80. The call at
  0x1635a05 builds the unknown argument diagnostic with the text at
  0x447d27 and kind 1 at +48. Its non-sentinel result takes 0x163207a
  to the error copy at 0x16344a0 and exits through 0x1634bc6. It does
  not reach child recursion at 0x1633e56 or validation at 0x16343d1.

[Static log](target.log) records selected VA bytes, .eh_frame bounds,
RELA destinations and six one-bit corruption controls. No byte masks.
[Before](before.log) has two failures among eleven tests, including
the unexpected version action after a prior invalid chain. [After](after.log)
has 25 passing tests across seven suites. An initial attempt to use
older local rlibs failed at compile time with missing APIs. The logs
use freshly built dependencies at lock SHA-256
`6ff9060ff076e5194343f4081b7c462a28a6772dde448fe7ec0a22ffcc300100`.

## Reproduce

From the repository root in Bash. A two-line test crate compiles the
complete CLI module with the real dependencies of node-runtime. For
the original failure substitute the base cli.rs while retaining the new
tests. The original run stopped after root_chain. The check reads the
captured ELF as data. Only Rust test harnesses run.

```bash
p=research/work-items/RE-012-node115-cli-command-factory/root-chain/pending-unknown
python3 -B "$p/check.py" | diff - "$p/target.log"
d=$(mktemp -d "$PWD/work/root-long.XXXXXX")
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --lib --locked \
    --offline --manifest-path src/node-runtime/Cargo.toml --target-dir "$d/target" -j2
cp src/hl-node/src/cli.rs "$d/"
printf 'pub extern crate node_runtime;\npub mod cli;\n' > "$d/lib.rs"
deps=$d/target/debug/deps
flags=(--edition=2024 -L "dependency=$deps")
for name in node_runtime net_utils node115_base chrono node115_startup_output node115_cli_validators global_constants; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1 || exit 1
    flags+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 "${flags[@]}" --crate-name hl_node --crate-type rlib "$d/lib.rs" -o "$d/libhl_node.rlib"
for suite in root_chain root_chain_scope pending_child pending_run_values writer_switch_suffix child_switches address_options; do
    rustc +1.95.0 "${flags[@]}" --test "src/hl-node/tests/$suite.rs" --extern "hl_node=$d/libhl_node.rlib" -o "$d/$suite"
    "$d/$suite" --test-threads=1
done
```

The result covers ordinary separate long names and local error categories.
Exact diagnostic rendering, setting propagation through every helper,
extra leading dashes, standalone `--`, short clusters and the smaller
runtime parser remain outside this check. No binary equivalence or gate claim.
