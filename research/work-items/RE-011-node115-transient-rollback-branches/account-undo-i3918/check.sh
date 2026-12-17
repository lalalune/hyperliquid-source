set -e
r=research/work-items/RE-011-node115-transient-rollback-branches
bash "$r/transfer-frame-i3918/check.sh"
python3 "$r/transfer-frame-i3918/replay.py" >work/i3918-transfer.log
cmp work/i3918-transfer.log "$r/transfer-frame-i3918/offline.log"
echo 'transfer-frame identical'
