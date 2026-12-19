#!/bin/bash
set -euo pipefail
p=research/work-items/RE-001-node115-connection-writers-2d4d2c0
rustc +1.95.0 -vV
python3 -c 'import elftools, capstone, platform; print(platform.python_version(), "pyelftools", elftools.__version__, "capstone", capstone.__version__)'
sha256sum "$p/extra.rs" research/work-items/RE-001-node115-gossip-errors-2d4d750/{extra.rs,compare.py} research/work-items/RE-001-node115-residual-gossip-writers/extra.rs \
    research/work-items/RE-008-node115-clocked-consensus-records/{build.sh,fields.rs} \
    research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.lock
python3 -B "$p/connection.py" "$1"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
