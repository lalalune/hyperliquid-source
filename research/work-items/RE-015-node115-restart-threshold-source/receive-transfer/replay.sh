set -euo pipefail
n=artifacts/node/115/hl-node
d=src/node115-restart-delay
echo 'RE-012 #3927 #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n"|sha256sum -c -
sha256sum "$n" "$d"/{Cargo.lock,Cargo.toml,src/lib.rs,tests/receive.rs} src/node115-restart-threshold/src/*.rs
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version | head -1
readelf -Wr "$n"|grep -E '^00000000064(df4a0|df6e8|e0990|e0fc0) '
readelf -wF "$n"|grep -E 'pc=0*(2aeaef0|2a91280|2ac0140)'
for pair in '2aeb1d9 2aeb1f9' '2aefe46 2aeff69' '2af0229 2af023d' '2af0381 2af0391' '2af0408 2af040d' '2af0476 2af049b' '2af0529 2af0577'; do
  set -- $pair
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$n"
done
python3 - <<'PY'
import struct
b=open('artifacts/node/115/hl-node','rb').read()
a=0x117c598
rel,size,aug,ptr=struct.unpack_from('<iIBi',b,a+8)
base=a+8+rel
lsda=a+17+ptr
assert (base,size,aug,lsda)==(0x2aeaef0,22372,4,0x25f180)
print('FDE',hex(a),b[a:a+21].hex(),'LSDA',hex(lsda))
assert b[lsda:lsda+2]==b'\xff\x9b'
p=lsda+2
def uleb():
    global p
    value=shift=0
    while True:
        c=b[p]
        p+=1
        value|=(c&127)<<shift
        if c<128:
            return value
        shift+=7
uleb()
assert uleb()==1
end=uleb()+p
edges={0x2aefe60:0x2af048b,0x2aefeae:0x2af0493,0x2af0381:0x2af0408,
       0x2aefef6:0x2af056a,0x2aeff09:0x2af047f,0x2aeff27:0x2af0476,
       0x2aeff31:0x2af0481}
while p<end:
    at=p
    offset,length,pad,action=[uleb() for _ in range(4)]
    for pc in list(edges):
        if base+offset<=pc<base+offset+length:
            assert action==0 and base+pad==edges.pop(pc)
            print(hex(at),b[at:p].hex(),hex(pc),'landing',hex(base+pad))
assert p==end and not edges
def check(at,origin,target):
    raw=b[at:at+4]
    def dest(x):
        return origin+int.from_bytes(x,'little',signed=True)
    assert dest(raw)==target
    for bit in range(32):
        assert dest((int.from_bytes(raw,'little')^(1<<bit)).to_bytes(4,'little'))!=target
    print(hex(at),'file offset',raw.hex(),hex(target),'32 mutations rejected')
check(0x604294+12,0x604294,0x2aefee7)
for pc,dest in [(0x2aefef6,0x2a91280),(0x2aeff09,0x2ac0140),(0x2af0570,0x2ac0140)]:
    assert b[pc-4096]==0xe8
    check(pc-4095,pc+5,dest)
for pc,dest in [(0x2aefeae,0x64e0990),(0x2aeff31,0x64e0990),(0x2af0556,0x64df4a0)]:
    assert b[pc-4096:pc-4094]==b'\xff\x15'
    check(pc-4094,pc+6,dest)
PY
for profile in dev release; do
  for crate in "$d" src/node115-restart-threshold; do
    echo "$crate $profile"
    cargo test -q --offline --locked --manifest-path "$crate/Cargo.toml" --profile "$profile"
  done
done
echo 'Focused checks complete'
