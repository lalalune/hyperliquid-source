set -euo pipefail
p=$(dirname "$0")
w=work/i3927/restart-budget
mkdir -p "$w"
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.toml,Cargo.lock,src/*.rs,tests/budget.rs} "$p/trace.rs"
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version|head -1
readelf -wf "$b"|grep -A1 '^0050c5c0'
readelf -wF "$b"|grep -E 'pc=0*(5cf2ff0|5cf3b90|2de7030)'
readelf -Wr "$b"|grep -E '^00000000064e052[08] '
for pair in '2e4adb0 2e4aef7' '5cf2ff0 5cf3046'; do
  set -- $pair
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile"
    flags=()
    if test "$profile" = release; then flags=(-O); fi
    rustc --edition 2024 "${flags[@]}" "$p/trace.rs" -o "$w/$profile"
    "$w/$profile" >"$w/$profile.log"
    sha256sum "$w/$profile.log"
done
cmp "$w/dev.log" "$w/release.log"
python3 - "$w/dev.log" <<'PY'
import capstone as cs,struct,sys
print('capstone',cs.__version__)
b=open('artifacts/node/115/hl-node','rb').read()
base=0x2e4adb0
a=0xca6ed8+0x50c5c0+8
def relative(k):return k+struct.unpack_from('<i',b,k)[0]
assert relative(a)==base and struct.unpack_from('<I',b,a+4)[0]==327
lsda=relative(a+9)
assert lsda==0x289cb4 and b[lsda:lsda+5]==bytes.fromhex('ff9b250121')
pos=lsda+5
def uleb():
    global pos
    x=s=0
    while True:
        y=b[pos]
        pos+=1
        x|=(y&127)<<s
        if y<128:return x
        s+=7
edges={}
while pos<lsda+38:
    at=pos
    off,n,pad,action=[uleb() for _ in range(4)]
    print(b[at:pos].hex(),hex(base+off),n,hex(base+pad) if pad else '-',action)
    for pc in [0x2e4ae4a,0x2e4aead]:
        if base+off<=pc<base+off+n:
            assert action==0
            edges[pc]=base+pad
assert pos==lsda+38 and edges=={0x2e4ae4a:0x2e4aed1,0x2e4aead:0x2e4aecc}
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ops={i.address:i for i in md.disasm(b[base-4096:base-4096+327],base)}
def imm(pc):return ops[pc].operands[-1].imm
def disp(pc):return ops[pc].operands[-1].mem.disp
assert disp(0x2e4ae0e)==68 and disp(0x2e4ae17)==69
assert ops[0x2e4ae1e].op_str=='r13b, 1' and imm(0x2e4ae22)==0x2e4ae2c
assert ops[0x2e4ae24].op_str=='bpl, bpl' and imm(0x2e4ae27)==0x2e4aea3
assert ops[0x2e4ae27].mnemonic=='je' and ops[0x2e4ae29].mnemonic=='lea'
assert ops[0x2e4ae52].mnemonic=='and' and disp(0x2e4ae52)==8
assert imm(0x2e4ae67)==0x2e4aeba and ops[0x2e4ae67].mnemonic=='jne'
for pc,target in [(0x2e4aead,0x64e0520),(0x2e4aed9,0x64e0528)]:
    assert pc+ops[pc].size+disp(pc)==target
def reference(delta,restore,zero):
    for start in range(257):
        for pending in [0,1]:
            if start==zero:
                yield (start,pending,1,257,start,imm(0x2e4aeb3))
            else:
                during=256 if start==256 else (start+delta)%256
                end=start if ((start!=256)&pending)==restore else during
                yield (start,pending,0,during,end,pending)
params=(disp(0x2e4ae29),imm(0x2e4ae63),0)
rows=[tuple(map(int,line.split())) for line in open(sys.argv[1])]
assert params==(-1,1,0) and rows==list(reference(*params))
for altered in [(1,1,0),(-1,0,0),(-1,1,1)]:
    n=sum(x!=y for x,y in zip(rows,reference(*altered)))
    assert n>0
    print('negative',altered,'mismatches',n)
print('matched',len(rows),'per profile')
for row in rows[:4]+rows[-4:]:print(row)
PY
