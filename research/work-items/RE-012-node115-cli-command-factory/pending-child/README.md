# RE-012 #3927 pending child options and recursive scan precedence

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2bac554d43fd9c5913c02032a2233c39e035e6ff. Independent MIT Rust in
src/hl-node/src/cli.rs and tests/pending_child.rs.

## Evidence

Change types: non-ui

Proof of change: after a bare --action the old parser stored --help as
the action. A pending --wei sent --version to the decimal callback.
Run options rejected unknown names as missing values. The scanner now
retains a missing occurrence while processing the following long name.

Observations at linked ELF VAs, selected paths only. The parent records
identify the commands. Both logs re-read names and registration calls,
the 14 required 0x425 and six optional 0x424 stores, and the two 0x424
run stores from RE-012-node115-cli-common-settings. Each includes the
0x20 value bit and 0x4 empty allowance and lacks 0x1000 and 0x2000.
Flipping each bit independently breaks the replay's eligibility check.

The recursive call at 0x1633e56 re-enters 0x1630c90. The option call
at 0x1631c90 reaches 0x163a070. See the raw slices in
../../RE-012-startup-output-settings-115/pending-run-values/target.log
for the absent suffix, pending tag 1, and ordinary zero classifier local.
With those settings, 0x162ce1d detects the double dash, and length >2
returns true through 0x162ce4f. This bypasses consumption at 0x1631290.
The help/version checks at 0x16382c0 precede the flag call and return
through 0x1634435 on a non-sentinel result. The ordinary lookup miss
at 0x1631f8d exits via 0x163207a. Both bypass the validation call at
0x16343d1. A regular switch proceeds to validation where a matched
option with zero values and no explicit minimum reaches 0x1650cc8.
The Rust error variants project those outcomes. Help/version assume
the special flags are enabled as in RE-012-node115-cli-version-labels.

## Reproduce

Repository root, Python 3.12.3, Linux x86-64 rustc/Cargo 1.95.0,
debug defaults. Stage the base once and resolve locks offline in isolation.

    d=work/pending3927
    p=research/work-items/RE-012-node115-cli-command-factory/pending-child
    mkdir -p "$d"
    git archive 2bac554d43fd9c5913c02032a2233c39e035e6ff src | tar xf - -C "$d"
    for x in hl-node node-runtime; do cargo metadata --offline --format-version 1 --manifest-path "$d/src/$x/Cargo.toml" >/dev/null; done
    cargo build --locked --offline --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target
    python3 -B "$p/check.py" src/hl-node/target >"$d/negative" # expected assertion
    diff "$d/negative" "$p/before.log"
    cp --parents src/hl-node/{src/cli.rs,tests/pending_child.rs} "$d"
    for t in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir "$t"
        python3 -B "$p/check.py" "$t" | diff - "$p/offline.log"
    done
    cargo test --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target --test pending_child --test root_chain --test writer_switch_suffix --test cli_and_workspace --test child_switches --test pending_run_values --test command_help --test command_version --test address_options

## Results and limitations

Runtime logs: before.log and offline.log retain all inputs, expectations,
observations, original bytes and resolved edges. tests.log records source
and lock digests and filtered offline results. An early probe during
dependency compilation failed E0463 and was rerun after Cargo finished.

Test results: 85/151 mismatches before, 0/151 twice with identical logs.
26 focused tests passed. Session make verify passed. Shared README.md
drift failed catalogue-check. No captured execution, byte comparison,
normalization, registration, helper closure or gate. Isolated occurrence,
ordinary settings, valid required peers. Single dashes, standalone --,
ties between errors and repeated pending keys remain unresolved. Next
check the runtime command decoder against these child tables.
