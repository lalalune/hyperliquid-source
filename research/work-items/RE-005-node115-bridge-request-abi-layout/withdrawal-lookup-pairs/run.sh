set -eu
p=$(dirname "$0")
echo "RE-005 #3917 | bash $0"
readelf --version | head -1
sha256sum src/node115-bridge-request-abi/tests/lookup.rs
bash "$p/../withdrawal-caller-guard/run.sh"
python3 -Bu "$p/replay.py"
