set -eo pipefail
p=research/work-items/RE-012-i3921-info-api-reference-placements
base=3d8b4c5ec7f38fbea1526f964ad9ef65d987c10a
tmp=$(mktemp -d work/token-tree.XXXXXX)
git archive "$base" src/info-api/src/position.rs src/info-api/src/position src/node115-risk-candidate-scan | tar -x -C "$tmp"
mkdir "$tmp/work"
python3 -B - "$p/position-zero-fold/replay.py" "$tmp" <<'PY'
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
