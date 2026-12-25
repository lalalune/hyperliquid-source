set -euo pipefail
p=$(dirname "$0")
w=work/i3927/restart-completion
mkdir -p "$w"
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.toml,Cargo.lock,src/*.rs,tests/completion.rs} "$p/trace.rs"
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version|head -1
readelf -wF "$b"|grep -E 'pc=0*(2b1d460|2b34500|2aaf700|2aae1b0)'
readelf -Wr "$b"|grep -E '^000000000(64dfe88|64df4a0|6449b00) '
for pair in '2b1d7a5 2b1d7bc' '2b34500 2b34894'; do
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
import capstone as cs,sys,hashlib,struct
print("capstone",cs.__version__)
b=open('artifacts/node/115/hl-node','rb').read()
base=0x2b34500
code=b[base-4096:base-4096+916]
assert hashlib.sha256(code).hexdigest()=='2df265cb5881d0507e3498a145a06268b256128efeadf95a703fed497f76b141'
a=0x1181f10+8
def relative(k):return k+struct.unpack_from('<i',b,k)[0]
assert relative(a)==base and struct.unpack_from('<I',b,a+4)[0]==916
lsda=relative(a+9)
assert lsda==0x264f30 and b[lsda:lsda+5].hex()=='ff9b59014b'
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
while pos<lsda+80:
    at=pos
    off,n,pad,action=[uleb() for _ in range(4)]
    print(b[at:pos].hex(),hex(base+off),n,hex(base+pad) if pad else '-',action)
    for pc in [0x59b,0x5e3,0x654,0x6c6,0x74d]:
        if off<=pc-0x500<off+n:
            edges[pc]=(pad+0x500,action)
assert pos==lsda+80 and edges=={0x59b:(0x7f4,7),0x5e3:(0x794,5),0x654:(0x7bf,5),0x6c6:(0x7a1,0),0x74d:(0x7f4,7)},edges
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ops={i.address-0x2b34000:i for i in md.disasm(code,base)}
def val(pc,op):
    i=ops[pc]
    assert i.mnemonic==op
    return i.operands[-1].imm
assert val(0x654,'call')==0x2aae1b0 and val(0x6c6,'call')==0x2aaf700
assert val(0x52c,'jne')==0x2b34520 and val(0x5bc,'jne')==0x2b345b0
assert ops[0x59b].operands[0].mem.disp==16 and ops[0x58a].operands[1].mem.disp==112
mask=2**64-1
def model(old,mode,early=False,skip=False):
    h=old^val(0x523,'xor')
    seen=consumed=0
    slot=int(mode!=0)
    def result(tag):return (tag,h,seen,slot,consumed)
    if not old&val(0x52e,'test') or old&val(0x536,'test'):return result(2)
    if not old&val(0x53e,'test'):
        consumed=int(val(0x542,'mov')==2)
    elif old&val(0x582,'test') and slot:
        clear=val(0x5b3,'and')
        seen=h&clear if early else h
        if mode==2:h&=~8
        if mode!=3:
            h&=clear
            if not h&val(0x5ce,'test'):slot=0
        elif skip:return result(2)
    count=h>>val(0x6b7,'shr')
    h=(h+val(0x6ab,'mov'))&mask
    one=val(0x6a3,'mov')
    return result(2 if count<one else int(count==one))
rows=[tuple(map(int,l.split())) for l in open(sys.argv[1])]
assert [(s,m) for s,m,*_ in rows]==[(c*64+f,m) for c in [0,1,2,3,mask>>6] for f in range(64) for m in range(4)]
for options in ({},{'early':True},{'skip':True}):
    errors=sum(model(s,m,**options)!=tuple(rest) for s,m,*rest in rows)
    print(options,len(rows),'mismatches',errors)
    assert bool(errors)==bool(options)
PY
