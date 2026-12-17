# RE-012 #3927 root chain callback and recursive validation

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fa94528ca753f29da127b2be2c86f8767b15156e. Independent MIT changes
in both cli.rs files and hl-node/tests/root_chain.rs.

## Evidence

Change types: non-ui

Proof of change: both parsers previously selected the last valid chain and
reported bad chains ahead of bad child styles. They now share the root
predicate and count check. A third invalid spelling wins over repetition.

Runtime logs: before.log and offline.log record static linked VA slices,
FDE bounds, projected result and both Rust results per input. tests.log
retains focused test outcomes. No captured code or parsed operation ran.

The root constructor evidence in RE-012-cli-config-115 links the 0x425
record to the chain name and registration. Rechecking the +40 call from
sibling child-occurrences selects 0x564df90 via 0x64aac08 (+24 differs).
Extract the 4+1 byte immediate and three overlapping dwords at offsets
0 and 3 from the callback. Wrong case, empty and extended inputs exercise
the failure loads from 0x94a8dc and 0x94a8e6. The word lacks mask 2
at the count check. Flipping the bit changes that decision.

At 0x1633e56 the parser calls its own FDE. The non-MIN64 branch at
0x1633e6d copies three 16-byte chunks to temporaries then to result +8,
+24 and +40 and stores RBX at +0. Both cleanup edges return at 0x1634bf6,
bypassing 0x16343d1. The success path installs the child at 0x1633f01
before the parent validation call. The two child error classes use the
run-values and run-switches evidence under RE-012-node115-cli-common-settings.
Wrapper punctuation and Rust enum display are local conventions.

## Reproduce

Repository root, Python 3.12.3 and rustc/Cargo 1.95.0 debug. Direct cargo
build --locked --offline --manifest-path src/hl-node/Cargo.toml failed
(locked.log). Resolve only in the archive as in run-values. Both lock
diffs added node115-checkpoint-clock-text and zmij dependency edges.
An initial edit omitted Chain::as_str (E0599), restored before replay.

    r=research/work-items/RE-012-node115-cli-command-factory/root-chain
    d=work/chain3927
    mkdir -p "$d"
    git archive fa94528ca753f29da127b2be2c86f8767b15156e src | tar xf - -C "$d"
    for x in hl-node node-runtime; do
        cargo metadata --offline --format-version 1 --manifest-path "$d/src/$x/Cargo.toml" >/dev/null
    done
    cargo build --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target
    python3 -B "$r/check.py" src/hl-node/target >"$d/base.log" # expected assertion
    diff "$d/base.log" "$r/before.log"
    cp --parents src/{hl-node,node-runtime}/src/cli.rs src/hl-node/tests/root_chain.rs "$d"
    for t in src/hl-node/target /tmp/node2; do
        cargo build --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir "$t"
        python3 -B "$r/check.py" "$t" | diff - "$r/offline.log"
    done
    cargo test --offline --locked --manifest-path "$d/src/hl-node/Cargo.toml" --target-dir src/hl-node/target --test root_chain --test writer_switch_suffix --test cli_and_workspace --test child_switches --test pending_run_values --test command_help
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test common_run_settings
    cargo test --offline --locked --manifest-path "$d/src/node-runtime/Cargo.toml" --target-dir src/hl-node/target --test runtime_integration cli_parsing_and_node115_validators

## Results and limitations

Test results: per parser 122/210 mismatches on base and 0/210 on each
of two builds with identical logs. 23 focused tests passed. Base make
verify passed, catalogue-check reported stale README.md. No masks, byte
comparison, registration or gate. Missing root in the smaller runtime
parser still has an early guard. Mixed invalid keys and missing values
remain open. Next check undeclared run option handling and attached RPC
suffix expectations in the incoming target_behavior_115 test.
