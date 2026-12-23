set -euo pipefail
packet=$(realpath "$(dirname "$0")")
bash "$packet/prepare.sh" "$@"
(
  cd work/i3928/model
  bash "$packet/compile.sh" 160
  cp ../direct160.a ../repeat.a
  bash "$packet/compile.sh" 160
  cmp ../repeat.a ../direct160.a
)
python3 -B "$packet/check.py" >work/i3928/observed.log
cmp "$packet/offline.log" work/i3928/observed.log
tail -1 work/i3928/observed.log
