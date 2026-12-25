set -eo pipefail
p=$(dirname "$(dirname "$0")")
bash "$p/runtime-root-eof/replay.sh" | diff - "$p/runtime-root-eof/target.log"
python3 -B "$p/frontend-root-eof/trace.py"
