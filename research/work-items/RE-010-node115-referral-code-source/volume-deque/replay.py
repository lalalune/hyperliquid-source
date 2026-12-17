"""Static #115 operands -> differential inputs for independent Rust. MIT."""
from hashlib import sha256
from pathlib import Path
import subprocess as sp
import tempfile
import capstone as cs

here = Path(__file__).resolve().parent
src = Path("src/node115-referral-code")
elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3924", digest, cs.__version__, sp.check_output(["rustc","-V"], text=True).strip())
sp.run(["python3", str(here.parent/"verify.py")], check=True, stdout=sp.DEVNULL)
print("parent FDE, bytes, facts and controls passed")
decoder = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
decoder.detail = True

def decode(start, end):
    rows = {i.address:i for i in decoder.disasm(elf[start-4096:end-4096],start)}
    assert sum(i.size for i in rows.values()) == end-start
    for i in rows.values():
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    return rows

def check(rows, facts):
    for addr, text in facts.items():
        i = rows[addr]
        assert i.mnemonic+" "+i.op_str == text, hex(addr)
    for addr in facts:
        i = rows[addr]
        changed = bytearray(i.bytes)
        changed[-1] ^= 1
        alt = next(decoder.disasm(bytes(changed),addr),None)
        assert alt is None or alt.mnemonic+" "+alt.op_str != facts[addr]
    print("changed instruction controls rejected",len(facts))

def run_probe(source):
    with tempfile.TemporaryDirectory() as tmp:
        lib = tmp+"/libreferral.rlib"
        opts = ["rustc","--edition=2021","-O"]
        sp.run(opts+["--crate-type=rlib","--crate-name=referral",src/"lib.rs","-o",lib],check=True)
        sp.run(opts+["--extern","referral="+lib,"-","-o",tmp+"/probe"],input=source,text=True,check=True)
        return sp.check_output([tmp+"/probe"],text=True)

if __name__ == "__main__":
    rows = decode(0x3c19460,0x3c1962e)
    check(rows,{
        0x3c1946e:"call 0x4716f00",0x3c19476:"je 0x3c19623",
        0x3c1947c:"mov rcx, qword ptr [rax + 0xa0]",0x3c19499:"jno 0x3c194c9",
        0x3c194c9:"mov rdi, qword ptr [rax + 0xb8]",0x3c194d5:"mov rdx, qword ptr [rax + 0xb0]",
        0x3c194f4:"ja 0x3c19506",0x3c19506:"mov rax, qword ptr [rax + 0xa8]",
        0x3c1950d:"imul r8, rdx, 0x38",0x3c19568:"je 0x3c19590",
        0x3c195be:"lea rcx, [rax + 0x38]",0x3c195c7:"lea rdx, [rax + 8]",
        0x3c195d0:"mov r13, qword ptr [rdx]",0x3c195d9:"jb 0x3c195f8",
        0x3c19611:"cmovb r13, rax",0x3c1961a:"cmp rbx, 0xf4240",0x3c19621:"jae 0x3c1962e",
        0x3c19623:"mov word ptr [rbp], 0xa9"})
    stride = rows[0x3c1950d].operands[-1].imm
    offset = rows[0x3c195c7].operands[-1].mem.disp
    expected = []
    for cap in range(1,18):
        for head in range(cap):
            for length in range(cap+1):
                # 194eb..19506 compares length to residual capacity.
                end, second = (cap,length-(cap-head)) if length>cap-head else (head+length,0)
                indices = [*range(head,end),*range(second)]
                expected.append(sum(1 << ((i*stride+offset)//8) % 61 for i in indices))
    actual = run_probe("""
use referral::volume::*;
fn main(){
    for cap in 1u64..=17 {
        let slots:Vec<u8>=(0..cap*7).flat_map(|i|(1u64<<(i%61)).to_le_bytes()).collect();
        let memory=Allocations::from([(17,slots.as_slice())]);
        for head in 0..cap {
            for len in 0..=cap {
                let mut user=vec![0;160];
                user.extend([cap,17,head,len].into_iter().flat_map(u64::to_le_bytes));
                println!("{}",total(&user,&memory).unwrap());
            }
        }
    }
}
""")
    assert list(map(int,actual.splitlines())) == expected
    print("matched two-span totals",len(expected),"output SHA256",sha256(actual.encode()).hexdigest())
