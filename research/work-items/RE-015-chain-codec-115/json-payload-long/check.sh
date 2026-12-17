set -eu
d=$(dirname "$0")
mkdir -p work
bash "$d/../json-payload-finite/check.sh" >work/chain-finite-retest.log 2>&1
head -4 work/chain-finite-retest.log
grep -E '^(test result|work/chain-|rejected)|  work/chain-key$' work/chain-finite-retest.log
python3 -B "$d/replay.py"
