set -eu
p=$(dirname "$0")
s=src/node115-bridge-request-abi
echo "RE-005 #3917 | bash $0"
readelf --version | head -1
python3 -c 'import capstone; print(capstone.__version__)'
sha256sum "$s"/src/handoff.rs "$s"/tests/handoff.rs
bash "$p/../withdrawal-reply-gates/run.sh"
python3 -Bu "$p/replay.py"
