set -e
r=research/work-items/RE-011-node115-transient-rollback-branches
bash "$r/provider-frame-i3918/check.sh"
python3 "$r/provider-frame-i3918/replay.py" >work/i3918-provider.log
cmp work/i3918-provider.log "$r/provider-frame-i3918/offline.log"
echo 'provider-frame identical'
