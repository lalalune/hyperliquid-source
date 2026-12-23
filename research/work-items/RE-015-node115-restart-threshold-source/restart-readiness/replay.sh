set -euo pipefail
p=$(dirname "$0")
w=work/i3927/restart-readiness
mkdir -p "$w"
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.toml,Cargo.lock,src/*.rs,tests/readiness.rs} "$p/trace.rs"
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version|head -1
readelf -wF "$b"|grep -E 'pc=0*(5cdb250|2b15630)'
readelf -Wr "$b"|grep -E '^000000000(64dfe80|6449b18) '
for pair in '2b15630 2b1564f' '5cdb250 5cdb4b2'; do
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
import capstone as cs,sys,hashlib
print("capstone",cs.__version__)
b=open('artifacts/node/115/hl-node','rb').read()
base=0x5cdb250
code=b[base-4096:base-4096+610]
assert hashlib.sha256(code).hexdigest()=='96d06feccaf58969655cd0bb8dba513d50156e4cfe795ece908cf10d83ae94e1'
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ins={i.address-0x5cdb000:i for i in md.disasm(code,base)}
def operand(pc,name):
    i=ins[pc]
    assert i.mnemonic==name
    return i.operands[-1].imm
# Static, stable-header branch paths. Use the target branch destinations
# to distinguish panic, early return and registration.
def branch(pc,taken):
    i=ins[pc]
    if taken:
        return operand(pc,i.mnemonic)-0x5cdb000
    return pc+i.size
def model(low,kind,identity=True,flip=False):
    word=0xa012ffff00000000|low
    def result(tag): return tag,word,kind
    if branch(0x262,bool(word & operand(0x25e,'test')) ^ flip)==0x3b6:
        return result(1)
    if branch(0x26f,word & operand(0x26b,'test'))==0x2d9:
        if branch(0x2e0,kind==0)==0x441:return result(2)
        if branch(0x2fa,kind!=1 if identity else kind==3)==0x2fc:return result(0)
        if branch(0x312,not word & operand(0x310,'test'))==0x3f4:return result(2)
        word &= operand(0x32b,'and')
        publish=0x37f
    else:
        if branch(0x287,not word & operand(0x283,'test'))==0x426:return result(2)
        publish=0x2cb
    kind=1
    word |= operand(publish,'or')
    return result(0)
rows=[tuple(map(int,l.split())) for l in open(sys.argv[1])]
assert [(a,b) for a,b,*_ in rows]==[(a,b) for a in range(256) for b in range(4)]
for options in ({},{'identity':False},{'flip':True}):
    errors=sum(model(a,b,**options)!=(r,h,s) for a,b,r,h,s in rows)
    print(options,len(rows),'mismatches',errors)
    assert bool(errors)==bool(options)
for pc in [0x2cf,0x32f,0x385]:
    assert ins[pc].mnemonic=='lock cmpxchg'
    retry=pc+ins[pc].size
    assert operand(retry,'jne')-0x5cdb000=={0x2cf:0x2b0,0x32f:0x310,0x385:0x370}[pc]
print('three CAS retry targets verified')
PY
