set -eo pipefail
p=research/work-items/RE-012-i3921-info-api-reference-placements
base=745b8354f89fc246f8e52fe8c7215b1a91dc4baa
tmp=$(mktemp -d work/token-tree.XXXXXX)
git archive "$base" src/info-api/src/position.rs src/info-api/src/position src/node115-risk-candidate-scan | tar -x -C "$tmp"
mkdir "$tmp/work"
python3 -B - "$p/position-zero-adjustment/replay.py" "$tmp" <<'PY'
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
