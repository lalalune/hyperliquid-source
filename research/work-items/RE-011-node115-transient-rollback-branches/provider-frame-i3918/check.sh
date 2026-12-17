set -e
r=research/work-items/RE-011-node115-transient-rollback-branches
bash "$r/log-checkpoint-i3918/history.sh"
python3 "$r/log-checkpoint-i3918/replay.py" >work/i3918-owner.log
cmp work/i3918-owner.log "$r/log-checkpoint-i3918/offline.log"
echo 'log-checkpoint identical'
