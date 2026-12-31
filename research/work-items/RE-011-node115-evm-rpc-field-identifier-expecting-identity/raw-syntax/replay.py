"""Static #115 RawValue diagnostics and buffered visitor replay."""
import hashlib
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import capstone

assert __debug__
packet = Path(__file__).resolve().parent
src = Path("src/node115-evm-rpc-field-identifier-expecting")
target = Path("artifacts/node/115/hl-node")
sha = lambda x: hashlib.sha256(x).hexdigest()
b = target.read_bytes()
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115",sha(b),"Capstone",capstone.__version__)
for tool in ("rustc","readelf"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
for row in check_output(["readelf","-SW",target],text=True).splitlines():
    if " .text " in row or " .rodata " in row:
        print(row)
        f = row.split()
        assert int(f[3],16)-int(f[4],16)==(4096 if ".text" in row else 0)
frames = [r for r in check_output(["readelf","-wf",target],text=True).splitlines() if " FDE " in r]
import struct
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True

def decode(start,end):
    row,=(r for r in frames if f'pc={start:016x}..{end:016x}' in r)
    raw=b[start-4096:end-4096]
    print(row,sha(raw))
    ins={i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in ins.values())==len(raw)
    return ins

def show(i):
    print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())

import json
def compare(source,label,start,end):
    with TemporaryDirectory(dir="work") as tmp:
        obj=Path(tmp)/"body.o"
        def compile_one():
            check_output(["rustc","--edition=2021","-O","--crate-type=lib","--emit=obj",source,"-o",obj])
            sym,=(r.split() for r in check_output(["nm","-S",obj],text=True).splitlines() if label in r)
            section=".text."+sym[-1]
            out=Path(tmp)/"raw"
            check_output(["objcopy","-O","binary","-j",section,obj,out])
            body=out.read_bytes()
            assert len(body)==int(sym[1],16)>0
            return body
        code=compile_one()
        assert compile_one()==code
        print(check_output(["objdump","-r",obj],text=True).split("RELOCATION RECORDS FOR [.text."+symname(obj,label)+"]:")[1].split("\n\n")[0])
        print(json.dumps(dict(target=sha(b),address=hex(start),size=end-start,label=label,
            dependency="shared serialization projection",source_sha256=sha(source.read_bytes()),
            raw_equal=b[start-4096:end-4096]==code,compiler_hex=code.hex(),offset=0,
            compiler_size=len(code),compiler_sha256=sha(code),masks=[]), sort_keys=True))

def symname(obj,label):
    row,=(r for r in check_output(["nm","-S",obj],text=True).splitlines() if label in r)
    return row.split()[-1]

def run(folder):
    for f in [src/x for x in "code_expected.rs data.rs data_map.rs error_body.rs error_code.rs keys.rs message.rs message_expected.rs raw_array.rs raw_expected.rs raw_json.rs raw_number.rs raw_object.rs raw_string.rs raw_syntax.rs".split()]+[folder/x for x in ("probe.rs","Cargo.lock","Cargo.toml")]:
        print(f.name,sha(f.read_bytes()))
    for flags in ([],["--release"]):
        result=check_output(["cargo","run","-q","--offline","--locked","--manifest-path",folder/"Cargo.toml","--target-dir","work/i3922/target",*flags])
        print(flags,sha(result),result.splitlines()[-1])
        yield result

if __name__=="__main__":
    ins={}
    for start,end in [(0x1742270,0x1742403),(0x5c54e90,0x5c55104),(0x5c54b60,0x5c54bc6)]:
        for a,i in decode(start,end).items():
            ins[a]=i
            show(i)
    def rip(a):return a+ins[a].size+ins[a].disp
    assert rip(0x17422c8)==rip(0x5c54b7b)==rip(0x5c54bc0)==0x64dfef0
    rel,=(r for r in check_output(["readelf","-rW",target],text=True).splitlines() if r.startswith("00000000064dfef0 "))
    print(rel)
    assert "RELATIVE" in rel and rel.endswith("5c54e90")
    assert rip(0x17422f6)==rip(0x5c54ba9)==0x449418
    fmt=b[0x449418:0x44942f]
    print("format",fmt.hex())
    assert fmt==b"\xc0\x09 at line \xc0\x08 column \xc0\0"
    table=rip(0x5c54e93)
    print(hex(table),b[table:table+100].hex())
    expected={}
    for tag,delta in enumerate(struct.unpack_from("<25i",b,table)):
        a=table+delta
        if tag<2:
            assert a==(0x5c54ea3,0x5c54fce)[tag]
            continue
        va=rip(a+11)
        n=ins[a+18].operands[-1].imm
        assert ins[a+23].mnemonic=="jmp"
        expected[tag]=b[va:va+n]
        print(tag,hex(a),hex(va),n,expected[tag].hex())
    def oracle(m):
        return b"".join(str(t).encode()+b" "+m.get(t,b"")+b"\n" for t in range(256))
    for result in run(packet):
        assert result==oracle(expected)+b"buffered syntax errors 261350\n"
        assert not result.startswith(oracle({**expected,2:expected[3],3:expected[2]}))
        assert not result.startswith(oracle({**expected,16:expected[16][:-1]}))
    compare(src/"raw_syntax.rs","raw_syntax..Message",0x5c54b60,0x5c54bc6)
