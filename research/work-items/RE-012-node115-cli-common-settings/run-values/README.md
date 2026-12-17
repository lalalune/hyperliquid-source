# RE-012 #3927 repeated run values before startup output construction

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a4af3bf19496bd3b2199196b723046fabb4ead3a. Independent MIT Rust
in hl-node, node-runtime and node115-startup-output.

## Evidence

Change types: non-ui

Proof of change: run-validator --replica-cmds-style=Actions
--replica-cmds-style=actions with --chain=Testnet previously succeeded.
Both CLI paths now reject the first spelling. A valid pair fails on
count. An invalid third value still reaches the style callback.
The shared byte predicate also drives the settings reader.

Runtime logs: before.log and offline.log give linked ELF VA bytes, FDE
bounds, method resolutions and Rust probe results. tests.log covers
parser integration and the output reader. No captured execution or I/O
from the parsed commands.

- Parent common constructor and sibling command-factory/child-occurrences
  establish the two callers, argument registration and shared validation
  walk. Here the two 0x424 records at 0x5657ec0 and 0x565932f are
  joined to that walk. 0x565945e changes the style internal name to
  actions while retaining the long name. The two slots selected by
  FF 50 28 at 0x1651585 are 0x64aacf8+40 and 0x64aa908+40.
  Selecting +24 instead resolves different methods in both tables.
- Clearinghouse strings reach 0x564e0f0. The zero-length branch and
  normal copy/free path both reach the success store at 0x564e153.
  0x5659830 compares lengths 7/14/21, using overlapping pairs of
  4/8/16-byte operands at offsets 3/6/5 respectively. The replay
  reconstructs all three spellings and the two overlapping error loads.
  A one-byte change in each spelling is a negative control.
- Non-success branches at 0x165159a. Success advances 24 bytes at
  0x1651604 and loops back at 0x1651615. The count check at 0x1651a06
  uses two and mask 2, clear in both words. Flipping it permits repeats.
  This explains why discarding earlier values or rejecting immediately
  on the second token gives incorrect results.

## Reproduce

Root, Python 3.12.3, rustc/Cargo 1.95.0, debug. The direct locked build
failed on this base because upstream 41190e80a enabled two dependencies
of node115-latency-ema-projection. Cargo metadata in the isolated copy
added only node115-checkpoint-clock-text and zmij edges in both locks.
No repository lock changes. Use a fresh directory and include the vendored
cc src/target modules (a broad target exclusion caused E0583 in initial
staging). The following equivalent staging uses tracked sources.

    p=research/work-items/RE-012-node115-cli-common-settings/run-values
    mkdir -p work/runval
    git archive a4af3bf19496bd3b2199196b723046fabb4ead3a src | tar xf - -C work/runval
    for x in hl-node node-runtime; do
        cargo metadata --offline --format-version 1 --manifest-path work/runval/src/$x/Cargo.toml >/dev/null
    done
    cargo build --locked --offline --manifest-path work/runval/src/hl-node/Cargo.toml --target-dir src/hl-node/target
    python3 -B "$p/replay.py" src/hl-node/target >work/runval/base.log # expected assertion
    diff work/runval/base.log "$p/before.log"
    cp --parents src/hl-node/src/cli.rs src/hl-node/tests/pending_run_values.rs src/node-runtime/src/cli.rs src/node115-startup-output/src/lib.rs work/runval
    for target in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path work/runval/src/hl-node/Cargo.toml --target-dir "$target"
        python3 -B "$p/replay.py" "$target" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path work/runval/src/hl-node/Cargo.toml --test writer_switch_suffix --test cli_and_workspace --test child_switches --test pending_run_values --test command_help --target-dir src/hl-node/target
    cargo test --locked --offline --manifest-path work/runval/src/node-runtime/Cargo.toml --test common_run_settings --target-dir src/hl-node/target
    cargo test --locked --offline --manifest-path src/node115-startup-output/Cargo.toml

## Results and limitations

The same 144 cases produced 90 mismatches on base and zero in each
of two separate target directories. The two replay logs were identical.

Test results: 23 focused tests passed, including error identity in both
parsers and distinct missing/empty cases. The file
base-checks.log records the direct cargo build --locked --offline
--manifest-path src/hl-node/Cargo.toml failure and isolated lock deltas.
Base make verify passed, make catalogue-check reported stale README.md.
The separate 216-case switch replay remained unchanged on build one.

The differential checks project acceptance, repeated-key rejection and
the first invalid style from static operands. Error punctuation belongs
to the local wrapper. Successful parsed values are checked separately by
Rust tests. No masks, binary match, registration or gate claimed. Excludes
allocation failures, malformed storage, mixed invalid keys and missing
values interleaved with repetitions. Next trace the root chain callback
and its position relative to recursive command validation.
