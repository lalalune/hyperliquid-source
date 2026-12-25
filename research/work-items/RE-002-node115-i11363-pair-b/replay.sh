set -euxo pipefail
export LC_ALL=C CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
p=research/work-items/RE-002-node115-i11363-pair-b
w=work/i11363-pair-b
mkdir -p "$w"
git rev-parse HEAD origin/main
uname -sm
python3 --version
rustup run 1.95.0 rustc -Vv
objdump --version | head -1
sha256sum artifacts/node/115/hl-node research/data-windows.json research/byte-windows.json
python3 -B "$p/verify.py" > "$w/replayed.json"
cmp "$p/records.json" "$w/replayed.json"
cmp "$p/digits.bin" "$w/digits.bin"
cmp "$p/LICENSE-http-MIT" "$w/LICENSE-http-MIT"
objdump -d -M intel --start-address=0x2e5ef30 --stop-address=0x2e61e64 artifacts/node/115/hl-node | sed -n '/^ *2e5f754:/,/^ *2e5f7e7:/p' | sed -E 's/ +<[^>]*>$//;s/[[:space:]]+$//' > "$w/replayed.txt"
cmp "$p/path.txt" "$w/replayed.txt"
sha256sum "$p"/{probe.rs,verify.py,digits.bin,records.json,path.txt}
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print(r["task"], r["sha256"],r["comparison"], r["rejected"]); print("Placed bytes",r["path"]["placed_equal"],"caller differences outside relocations",len(r["caller"]["nonrelocation_mismatch_VAs"]))' "$w/replayed.json"
git rev-parse HEAD
echo PASS
