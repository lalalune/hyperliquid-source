set -eu
p=$(dirname "$0")
python3 -V
sha256sum "$p"/{recover.py,../key-unwind/pads.py,../key-vector/vector.py,../read-frontier/probe.py} research/work-items/RE-010-node115-exchange-transitions/periodic.py tools/bole_rate115.py
python3 -B "$p/recover.py"
