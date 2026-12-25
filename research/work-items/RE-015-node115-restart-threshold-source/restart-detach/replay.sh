set -euo pipefail
c=src/node115-restart-delay
p=$(dirname "$0")
w=work/i3927dec/detach
mkdir -p "$w"
b=artifacts/node/115/hl-node
echo "RE-012 #3927 bash $p/replay.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.toml,Cargo.lock,src/*.rs,tests/detach.rs} "$p"/{trace.rs,replay.sh}
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version | head -1
readelf -wF "$b"|grep -E 'pc=0*(2b3c9d0|2ac0140|2b19230|2aae1b0|2aaf700)'
readelf -Wr "$b"|grep -E '^000000000(6449b20|64dfe88|64df4a0) '
for r in '2b3ca6f 2b3ca96' '2ac01a2 2ac01c1' '2b19230 2b194e3'; do
  set -- $r
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$b"
done
for profile in dev release; do
  echo "$profile"
  flags=()
  if test "$profile" = release; then flags=(-O); fi
  cargo test -q --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile"
  cargo build -q --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile" --target-dir "$w/build"
  dir=$w/build/${profile/dev/debug}
  rustc --edition 2024 "${flags[@]}" "$p/trace.rs" --extern node115_restart_delay="$dir/libnode115_restart_delay.rlib" -L dependency="$dir/deps" -o "$w/$profile"
  "$w/$profile" >"$w/$profile.log"
  sha256sum "$w/$profile.log"
done
cmp "$w/dev.log" "$w/release.log"
python3 - "$w/dev.log" <<'PY'
import capstone as cs, struct, hashlib, sys
print("capstone",cs.__version__)
b=open("artifacts/node/115/hl-node","rb").read()
pc=0x2b19230
code=b[pc-4096:0x2b194e3-4096]
assert hashlib.sha256(code).hexdigest()=="2286082dd6f0264467a234f9fc4b04f54217eaca98c2d6dc40a874ffc40013aa"
def relative(a):return a+struct.unpack_from("<i",b,a)[0]
fde=0xca6ed8+0x4d7d38
assert relative(fde+8)==pc and struct.unpack_from("<I",b,fde+12)[0]==len(code)
a=relative(fde+17)
assert a==0x2624b0 and b[a:a+5].hex()=="ff9b4d013f"
end=a+5+b[a+4]
a+=5
def uleb():
    global a
    x=s=0
    while True:
        v=b[a]; a+=1
        x|=(v&127)<<s
        if v<128:return x
        s+=7
edges={}
while a<end:
    off,n,pad,act=[uleb() for _ in range(4)]
    print(hex(pc+off),n,hex(pc+pad) if pad else "-",act)
    for call in (0x2b192f8,0x2b1935a,0x2b19392):
        if pc+off<=call<pc+off+n:edges[call]=(pc+pad,act)
assert a==end and edges=={0x2b192f8:(0x2b19413,5),0x2b1935a:(0x2b193e5,0),0x2b19392:(0x2b193f5,0)},edges
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ops={i.address:i for i in md.disasm(code,pc)}
ops.update({i.address:i for i in md.disasm(b[0x2abf1a2:0x2abf1c1],0x2ac01a2)})
def val(at,name):
    i=ops[at]
    assert i.mnemonic==name and i.operands[-1].type==cs.CS_OP_IMM
    return i.operands[-1].imm
assert 0x2b3ca8e+struct.unpack_from("<i",b,0x2b3ba8a)[0]+ops[0x2ac01be].operands[0].mem.disp==0x6449b20
assert val(0x2b19271,"jne")==0x2b19250 and val(0x2b19276,"je")==0x2b19347
assert val(0x2b192f8,"call")==0x2aae1b0 and val(0x2b19392,"call")==0x2aaf700
assert val(0x2b1934b,"jne")==0x2b19365 and ops[0x2b1935a].operands[0].mem.disp==24
mask=2**64-1
def expected(old,mode,mutation=""):
    slot=int(mode>=2)
    h=old
    consumed=0
    out=wake=mask
    def result(code):return code,h,slot,consumed,out,wake
    if old==val(0x2ac01ae,"mov") and mutation!="skip_fast":
        h=val(0x2ac01a9,"mov")
        return result(0)
    if not old&val(0x2b19253,"test"):return result(2)
    done=old&val(0x2b19258,"test")
    h&=val(0x2b1925b if done and mutation!="clear_registered" else 0x2b19244,"mov")
    if done:
        out=h
        consumed=1
        if mode%2 and mutation=="escape_output":return result(2)
    if not h&val(0x2b19347,"test") and slot:
        wake=h
        slot=0
        if mode>=4 and mutation!="catch_waker":return result(2)
    count=h>>val(0x2b19371,"shr")
    h=(h+val(0x2b19365,"mov"))&mask
    return result(2 if not count else int(count==val(0x2b19375,"cmp")))
rows=[tuple(map(int,line.split())) for line in open(sys.argv[1])]
assert [(x,m) for x,m,*_ in rows]==[(64*n+f,m) for n in (0,1,2,3,mask>>6) for f in range(64) for m in range(6)]
for mutation in ("","skip_fast","clear_registered","escape_output","catch_waker"):
    errors=sum(tuple(rest)!=expected(x,m,mutation) for x,m,*rest in rows)
    print(mutation or "target",len(rows),"mismatches",errors)
    assert bool(errors)==bool(mutation)
PY
