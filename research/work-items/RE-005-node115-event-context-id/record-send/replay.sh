set -eu
d=research/work-items/RE-005-node115-event-context-id/record-send
s=src/node115-event-context-id/ledger_send.rs
w=$1
mkdir -p "$w"
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
sha256sum "$t" "$s"
rustc -V
objdump -v | head -1
python3 - <<'PY'
import struct
b=open('artifacts/node/115/hl-node','rb').read()
for f,a,n in [(0xf621d8,0x51fbe10,344),(0xf62228,0x51fc5d0,378),(0xf62278,0x51fc750,405),(0x132dc48,0x51ca4e0,740)]:
    d,l=struct.unpack_from('<iI',b,f+8)
    assert (d+f+8,l)==(a,n)
    print('FDE',hex(f),hex(a),n)
    if n==740: break
    body=b[a-4096:a-4096+n]
    for ins in ['4c8d442410','0f1083500b0000','488b83600b0000','488dbb98070000']:
        assert bytes.fromhex(ins) in body
    call,=[i for i in range(n-4) if body[i]==232 and a+i+5+struct.unpack_from('<i',body,i+1)[0]==0x51ca4e0]
    assert body[call-15:call] == bytes.fromhex('488d542444488d4c24504c8d442410' if n==405 else '488d542404488d4c24304c8d442410')
    print('handoff',hex(a+call),body[call-44:call+5].hex())
PY
objdump -w -Mintel -d --start-address=0x51ca4e0 --stop-address=0x51ca7c4 "$t"
readelf -Wr "$t" | grep -E '^0+64(df508|ebbd8|e0f70|e0f78|e0aa0|e0990) '
for opt in 0 3; do
  rustc --edition 2021 -C opt-level=$opt "$d/probe.rs" -o "$w/check"
  "$w/check"
done
sed 's/header\[8\.\.20\]/header[12..24]/' "$s" >"$w/bad.rs"
sed '1c #[path="bad.rs"]' "$d/probe.rs" >"$w/bad_probe.rs"
rustc --edition 2021 -O "$w/bad_probe.rs" -o "$w/bad"
ulimit -c 0
if "$w/bad" >"$w/negative" 2>&1; then exit 1; fi
grep 'assertion .* failed' "$w/negative"
echo 'PASS shifted block time rejected'
