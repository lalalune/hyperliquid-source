set -euo pipefail
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{Cargo.lock,Cargo.toml,src/*.rs,tests/output.rs}
uname -sm
rustc -V
cargo -V
python3 -V
readelf --version|head -1
readelf -wF "$b" |grep -E 'pc=0*(2a91280|2b3c9d0|2b1d460|1535fd0|2e4adb0|2b15630|5cdb250|2aae1b0)'
python3 - <<'PY'
import capstone as cs, subprocess, struct
print('capstone',cs.__version__)
path='artifacts/node/115/hl-node'
b=open(path,'rb').read()
rel={0x6449b00:0x2b1d460,0x6449b18:0x2b15630,0x64dfe80:0x5cdb250,0x64e0a20:0x1535fd0}
for line in subprocess.check_output(['readelf','-Wr',path],text=True).splitlines():
    r=line.split()
    if r and r[0].startswith('00000000064') and int(r[0],16) in rel:
        print(line)
        assert r[2]=='R_X86_64_RELATIVE' and int(r[3],16)==rel.pop(int(r[0],16))
assert not rel
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
ops={}
for a,z in [(0x2a913a6,0x2a913ce),(0x2a91416,0x2a9143b),(0x2b3ca6f,0x2b3cb70),
            (0x2b3cbae,0x2b3cbc0),(0x2b1d4d7,0x2b1d4e5),(0x2b1d5cc,0x2b1d7ad),
            (0x1535fd0,0x1535fed),(0x2e4adc7,0x2e4add0),(0x2e4ae3a,0x2e4ae63),
            (0x2b15630,0x2b15735)]:
    for i in md.disasm(b[a-4096:z-4096],a):
        ops[i.address]=i
        print(hex(i.address),i.bytes.hex(),f'{i.mnemonic} {i.op_str}'.rstrip())
    assert i.address+i.size==z
def resolves(raw,pc,want):
    i=next(md.disasm(raw,pc))
    op=i.operands[-1]
    return (op.imm if op.type==cs.CS_OP_IMM else i.address+i.size+op.mem.disp)==want
n=0
for pc,want in [(0x2a913a6,0x2b3c9d0),(0x2a913c4,0x2e4adb0),(0x2b3ca87,0x6449b00),
                (0x2b1d643,0x64e0a20),(0x2b1d65a,0x64df4a0),(0x2b1d6c4,0x2aae1b0),
                (0x2b1d75d,0x2aae1b0),(0x2b15645,0x64dfe80),(0x2b1564d,0x2b156ae),
                (0x2b15679,0x2b1571c),(0x2b1571c,0x6068d2)]:
    i=ops[pc]
    assert resolves(i.bytes,pc,want)
    for k in range(8*(i.disp_size or i.imm_size)):
        raw=bytearray(i.bytes)
        raw[-1-k//8]^=1<<(k%8)
        assert not resolves(raw,pc,want)
        n+=1
print('rejected relative bit changes',n)
msg=b[0x6068d2:0x6068d2+34]
print(msg)
assert msg==b'JoinHandle polled after completion'
# Decode both the producer frame and the reader instead of assuming an ABI.
def arg(pc):return ops[pc].operands[-1].imm
def off(pc,j=0):return ops[pc].operands[j].mem.disp
task=off(0x2b3cb44,1)
assert off(0x2b3ca8e)-task==off(0x2e4ae41,1)==16
assert off(0x2e4ae4a)==24
stage=off(0x2b3caba)-task
assert stage==off(0x2b1d4db)==off(0x2b1566c)==56
assert arg(0x2b3caba)==arg(0x2b1d4db)==0
assert arg(0x2b1d6c9)==arg(0x2b1566c)==2
base=off(0x2b1d718)
assert arg(0x2b1d718)==arg(0x2b15674)==1
assert off(0x2b1d709)-base==off(0x2b15688,1)-stage==8
assert off(0x2b1d70e)-base==16
assert off(0x2b156a1)==8 and arg(0x2b15696)==0
print('task',task,'stage',stage,'result at',stage+8,'worker word at',stage+16)
PY
for profile in dev release; do
  echo "$profile"
  cargo test --offline --locked -q --manifest-path "$c/Cargo.toml" --profile "$profile"
done
echo 'Focused checks complete'
