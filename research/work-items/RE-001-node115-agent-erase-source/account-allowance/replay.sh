set -euo pipefail
q=$(dirname "$0")
s=src/node115-agent-erase-state
b=artifacts/node/115/hl-node
mkdir -p work
bash "$q/../raw-approval/replay.sh" >work/account-history.log
grep -E 'exact FDEs|call inputs|^rustc |^GNU|^Python|test result|^\{' work/account-history.log
sha256sum "$b" "$s"/{approval,tracker,approval/accounts}.rs research/work-items/RE-010-node115-agent-approval/{verify.py,cases.jsonl,writes.jsonl} tools/risk_position_update115.py
readelf -wf "$b"|grep -E 'pc=0*(29dfea0|294bcd0|46f3fc0|2a8ae60|46e7ff0|46e87c0|46e83c0|2c75620)\.'
readelf -rW "$b"|grep -E '^0+64e(5be8|4ea8|7ee0) '
dump(){ objdump -Mintel -d --start-address="$1" --stop-address="$2" "$b" | sed 's/ <.*//;s/ *$//'; }
dump 0x2c75620 0x2c7637b | grep -E '0x510|64e5be8|64e7ee0|2c75(e79|edc|f2f|f4f|f54|ff5):|2c757(80|4b):|2c75813:'
dump 0x46f3fc0 0x46f40b0 | grep -E 'jmp|64fdb|7d92'
for pair in '0x46e7ff0 0x46e83b8' '0x46e83c0 0x46e8788' '0x46e87c0 0x46e8b88'; do
    dump $pair | grep -E 'movabs|0x58\],0x|7db8|add +r14,0x14'
done
for pair in '0x7d92d4 0x7d92e4' '0x7db81e 0x7db8d2'; do
    set -- $pair
    objdump -s --start-address=$1 --stop-address=$2 "$b" | sed 's/ *$//'
done
for pair in '0x2a8ae60 0x2a8b095' '0x29dfea0 0x29dfefe' '0x294bcd0 0x294bd73'; do
    dump $pair | grep -E 'call|add |cmov|jb |0x(40|48|50|58)\]'
done
dep=$(python3 - <<'PYTHON'
import json
rows = map(json.loads,open('work/decoded-build.jsonl'))
[path] = [path for r in rows if r.get('target',{}).get('name')=='node115_nonce_key_decode'
          for path in r['filenames'] if path.endswith('.rlib')]
print(path)
PYTHON
)
r=$s/target/release
rustc +1.95.0 --edition 2024 -O "$q/probe.rs" -L dependency="$r/deps" --extern node115_agent_erase_state="$r/libnode115_agent_erase_state.rlib" --extern node115_nonce_key_decode="$dep" -o work/agent-account
python3 -B "$q/check.py"
