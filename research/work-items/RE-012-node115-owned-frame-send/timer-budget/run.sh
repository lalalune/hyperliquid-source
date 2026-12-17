set -euo pipefail
p=$(dirname "$0")
s=src/node115-owned-frame-send
sha256sum "$s"/{lib.rs,Cargo.lock,tests/*.rs}
bash "$p/../lazy-registration/run.sh"
bash "$p/../chunk-timer-owner/trace.sh"
