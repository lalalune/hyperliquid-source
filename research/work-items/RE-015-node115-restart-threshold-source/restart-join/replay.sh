set -euo pipefail
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
echo 'RE-012 #3927 node #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.lock,Cargo.toml,src/*.rs,tests/child.rs}
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version | head -1
readelf -wF "$b" | grep -E 'pc=0*(2a91280|2a90e10|2aeaef0|2e4adb0|5ce1860)'
readelf -Wr "$b" | grep -E '^00000000064(e1880|df508|df480|e136[08]|df4a0) '
for pair in '2aefed4 2aeff31' '2a91280 2a915c0' '2a90e10 2a90ef3'; do
  set -- $pair
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
python3 - <<'PY'
import capstone as cs, struct
print('capstone',cs.__version__)
b=open('artifacts/node/115/hl-node','rb').read()
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ops={}
for start,end in [(0x2aefed4,0x2aeff31),(0x2a91280,0x2a915c0),(0x2a90e10,0x2a90ef3)]:
    for i in md.disasm(b[start-4096:end-4096],start):
        ops[i.address]=i
    assert i.address+i.size==end
def verify(raw,base,target):
    def ok(word):
        return base+int.from_bytes(word,'little',signed=True)==target
    assert ok(raw)
    for k in range(32):
        assert not ok((int.from_bytes(raw,'little')^(1<<k)).to_bytes(4,'little'))
    print(hex(base),raw.hex(),hex(target),'32 rejected')
for pc,target in [(0x2aefef6,0x2a91280),(0x2a91356,0x451330),(0x2a913a6,0x2b3c9d0),
                  (0x2a913c4,0x2e4adb0),(0x2a91433,0x2a90e10),(0x2a90e20,0x24a7c50),
                  (0x2a90e31,0x64e1880),(0x2a90e3d,0x4304a5),(0x2a90e47,0x2b41590)]:
    i=ops[pc]
    verify(i.bytes[-4:],pc+i.size,target)
for pc,table,offsets in [(0x2a9129b,0x603388,[43,580,567,86]),
                         (0x2a912e8,0x603398,[120,629,609,510]),
                         (0x2a9149a,0x6033a8,[554,664,649,306])]:
    i=ops[pc]
    verify(i.bytes[-4:],pc+i.size,table)
    for j,offset in enumerate(offsets):
        target=0x2a91280+offset
        assert target in ops
        verify(b[table+j*4:table+j*4+4],table,target)
for a,s in [(0x451330,b'async_wait_inner'),(0x4304a5,b'\xc0\x02: \xc0\0')]:
    assert b[a:a+len(s)]==s
    print(hex(a),s.hex(),s)
a=0x116fe70
rel,size,n,ptr=struct.unpack_from('<iIBi',b,a+8)
base=a+8+rel
lsda=a+17+ptr
assert (base,size,n,lsda)==(0x2a91280,832,4,0x255e40)
assert b[lsda:lsda+5].hex()=='ff9b51014c'
p=lsda+5
def uleb():
    global p
    x=shift=0
    while True:
        y=b[p]
        p+=1
        x|=(y&127)<<shift
        if y<128:return x
        shift+=7
edges={0x2a913a6:0x2a9153a,0x2a913c4:0x2a91544,0x2a91413:0x2a91527,0x2a91433:0x2a9152e}
while p<lsda+81:
    at=p
    off,length,pad,action=[uleb() for _ in range(4)]
    for pc in list(edges):
        if base+off<=pc<base+off+length:
            print(hex(pc),b[at:p].hex(),hex(base+pad))
            assert base+pad==edges.pop(pc) and action==0
assert p==lsda+81 and not edges
PY
for profile in dev release; do
  echo "$profile"
  cargo test -q --offline --locked --profile "$profile" --manifest-path "$c/Cargo.toml"
done
echo 'Focused checks complete'
