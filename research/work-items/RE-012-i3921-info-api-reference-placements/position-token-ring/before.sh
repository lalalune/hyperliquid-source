set -eo pipefail
p=research/work-items/RE-012-i3921-info-api-reference-placements
base=0ebdeaa93aef8f2aee7666af947a9d9b26682c57
tmp=$(mktemp -d work/token-ring.XXXXXX)
git archive "$base" src/info-api/src/position.rs src/info-api/src/position src/node115-risk-candidate-scan | tar -x -C "$tmp"
mkdir "$tmp/work"
python3 -B - "$p/position-token-ring/replay.py" "$tmp" <<'PY'
import sys,runpy,os
m=runpy.run_path(sys.argv[1])
case=next(m["cases"]())
os.chdir(sys.argv[2])
try: m["h"].compare([case])
except AssertionError as err:
    assert err.args[0]==(0,"GroupModeTwo",case[-1])
    print("baseline mismatch",err)
else: raise AssertionError("expected mismatch")
PY
