#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
packet=research/work-items/RE-012-node115-part-node-runtime-01-proof
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/verify.py" | diff -u "$packet/target.log" -
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/hl-node/Cargo.toml \
    --test short_display --test cli_and_workspace --test command_help --test command_version \
    --test pending_child --test pending_run_values --test root_chain --test root_chain_scope \
    --test child_switches --test writer_switch_suffix
