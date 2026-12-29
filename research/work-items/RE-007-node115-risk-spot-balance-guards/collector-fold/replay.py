"""Static RE-007 spot fold differential. Run at the repository root."""
from pathlib import Path
from hashlib import sha256
import struct
import sys
import subprocess as sp
import tempfile
import capstone

sys.path.insert(0, "tools")
import x86_115 as x

if not __debug__:
    raise RuntimeError("enable assertions")
blob = x.BINARY.read_bytes()
assert sha256(blob).hexdigest() == x.SHA256
image = x.Image(blob)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print("RE-007 #115", x.SHA256, capstone.__version__, sp.getoutput("rustc --version"))
for start, end, stop in [
    (0x3bf4430,0x3bf48df,0x3bf4683), (0x3c6ddd0,0x3c6df5a,0x3c6de15),
    (0x3d9d170,0x3d9d471,0x3d9d20a), (0x3ebd5a0,0x3ebd80e,0x3ebd61e),
    (0x3914b40,0x3914dd7,0x3914dd7), (0x45584b0,0x45585d1,0x45585d1)
]:
    assert image.fde(start) == (start,end)
    body = blob[image.offset(start):image.offset(end)]
    print("FDE",hex(start),hex(end),sha256(body).hexdigest())
    for i in md.disasm(body,start):
        if start != 0x3bf4430 or i.address >= 0x3bf45d0:
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")
        if i.address+i.size == stop:
            break
    assert i.address+i.size == stop

m = x.Machine(image)
m.real = {0x45584b0}
base = x.HEAP_BASE
put = m.memory.put_bytes
def words(addr,*values):
    put(addr,struct.pack("<"+"Q"*len(values),*values))

def node(addr,key,amount):
    words(addr+8,key)
    words(addr+0x60,amount,91,92)
    put(addr+0x16a,b"\x01\0")

cases, expected = [], []
for kind in range(7):  # five ring heads, internal tree and null root
    for token in [0,1,2,3,4,5,6,2**64-1]:
        for flip in range(22):
            m.memory.reset(8192)
            dest,folder,ptr,context,users = [base+i for i in (0,64,128,136,176)]
            accounts,out,data = base+256,base+640,base+1024
            put(out,bytes(40))
            words(folder,4,out,1,ptr,123)
            words(ptr,context)
            words(context,users,base+224,base+232)
            words(base+224,token,77)
            user = bytearray([50]+[0]*18+[token%256])
            put(users,user)
            if flip < 20:
                user[flip] ^= 1
            elif flip == 21:
                user[-1] = 77
            put(accounts+88,user)
            if kind < 5:
                words(accounts,5,data,kind,3)
                for idx,(key,value) in enumerate([(1,101),(3,0),(5,2**64-1)]):
                    words(data+32*((kind+idx)%5),key,value,91,92)
            else:
                words(accounts,1<<63,data if kind==5 else 0,1 if kind==5 else 0,3 if kind==5 else 0)
                node(data,3,0)
                words(data+0x170,data+512,data+1024)
                node(data+512,1,101)
                node(data+1024,5,2**64-1)
            assert m.run(0x3914b40,{x.RDI:dest,x.RSI:accounts,x.RDX:1,x.RCX:folder}) == dest
            cap,p,n,a,b = struct.unpack("<5Q",m.memory.bytes_at(dest,40))
            assert (cap,p,a,b)==(4,out,ptr,123) and n in (1,2)
            assert m.memory.bytes_at(out,40)==bytes(40)
            if n==2:
                assert m.memory.bytes_at(out+40,20)==user
                result = "%d %d"%struct.unpack("<QQ",m.memory.bytes_at(out+64,16))
            else:
                result = "-"
            cases.append(f"{kind} {token} {flip}")
            expected.append(result)
            if flip in (19,20,21):
                print(cases[-1],result)
assert {0x45584b0,0x3914cbd,0x3914d1e,0x3914d11} <= m.seen
print("all expected",sha256("\n".join(expected).encode()).hexdigest())

src = Path("src/node115-risk-spot-balance-guards/src")
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for module in ("caller_inputs","selection","collector"):
        (root/f"{module}.rs").write_bytes((src/f"{module}.rs").read_bytes())
    probe = root/"probe.rs"
    probe.write_text("""
#![allow(dead_code)]
mod caller_inputs;
mod selection;
mod collector;
mod producer;
use producer::{Balances,fold};
use std::collections::{VecDeque,BTreeMap};
fn main() {
    for line in std::io::stdin().lines() {
        let v: Vec<usize> = line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect();
        let (kind,token,flip) = (v[0],v[1],v[2]);
        let mut user = [0;20];
        user[0] = 50;
        user[19] = token as u8;
        let mut other = user;
        other[19] = 77;
        let keys = selection::CollectionKeys{users:[user,other],tokens:[token,77]};
        if flip < 20 { user[flip] ^= 1; }
        if flip == 21 { user = other; }
        let entries = [(1,[101,91,92]),(3,[0,91,92]),(5,[u64::MAX,91,92])];
        let mut ring = VecDeque::with_capacity(5);
        ring.extend(entries);
        for _ in 0..kind {
            ring.push_back(entries[0]);
            ring.pop_front();
        }
        for j in 0..3 { ring[j]=entries[j]; }
        let tree = if kind==5 { BTreeMap::from(entries) } else { BTreeMap::new() };
        let balances = if kind<5 {Balances::Ring(&ring)} else {Balances::Tree(&tree)};
        let mut rows = vec![collector::Row{key:[0;20],opaque:[0;4],value:[0;2]}];
        fold(&keys,[(user,balances)],&mut rows);
        assert_eq!(rows[0].value,[0,0]);
        if rows.len()==1 { println!("-"); } else {
            assert_eq!(rows.len(),2);
            assert_eq!(rows[1].key,user);
            println!("{} {}",rows[1].value[0],rows[1].value[1]);
        }
    }
}
""", encoding="utf-8")
    code = (src/"producer.rs").read_text(encoding="utf-8")
    for name,old,new in [("base","",""),("repeat","",""),("user","keys.users[0]","keys.users[1]"),
                         ("token","amount(keys.tokens[0])","amount(keys.tokens[1])"),
                         ("zero",".filter(|&n| n != 0)","")]:
        assert old in code
        (root/"producer.rs").write_text(code.replace(old,new), encoding="utf-8")
        exe = root/"probe"
        sp.run(["rustc","--edition=2021","-O",probe,"-o",exe],check=True)
        got = sp.check_output([exe],input="\n".join(cases),text=True).splitlines()
        assert len(got)==len(expected)
        print(name,sum(a==b for a,b in zip(got,expected)),"/",len(got))
        assert (got==expected)==(name in ("base","repeat"))
