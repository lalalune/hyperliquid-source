set -eo pipefail
p=$(dirname "$(dirname "$0")")
bash "$p/runtime-cross-options/replay.sh" | diff - "$p/runtime-cross-options/static.log"
python3 -B "$p/../RE-012-node115-cli-empty-help/verify.py"
python3 -B "$p/runtime-root-eof/trace.py"
