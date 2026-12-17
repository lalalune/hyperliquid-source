set -euo pipefail
q=research/work-items/RE-005-node115-delayed-action-wire
p=research/work-items/RE-005-node115-action-named-wire
e=$q/governance-handoff
a=src/action-wire
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{src/user/msgpack/governance.rs,tests/delayed_governance.rs} "$p/governance-dispatch/target.log" "$q/inline-writer-errors/probe.py"
python3 -B "$p/governance-dispatch/dispatch.py" | diff - "$p/governance-dispatch/target.log"
python3 -B "$e/replay.py" | diff - "$e/target.log"
bash "$q/inline-writer-errors/test.sh"
