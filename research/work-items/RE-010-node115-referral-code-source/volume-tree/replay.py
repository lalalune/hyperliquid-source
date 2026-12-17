"""MIT. Compare the registration reader to a parent-link cursor derived from #115."""
from hashlib import sha256
from pathlib import Path
from runpy import run_path

base = Path(__file__).resolve().parent.parent/"volume-deque/replay.py"
assert sha256(base.read_bytes()).hexdigest() == "4aa8c4374e47ae4b34b055dcf7bfe4924f8f69da72f6dda57faa4377478cbdc5"
common = run_path(str(base))
decode, check = common["decode"], common["check"]
header = decode(0x3c1947c,0x3c194c9)
loop = decode(0x3c19558,0x3c19582)
load = decode(0x3c195d0,0x3c195d9)
from contextlib import redirect_stdout
from io import StringIO
with redirect_stdout(StringIO()) as listing:
    rows = decode(0x37c6220,0x37c6448)
for line in listing.getvalue().splitlines():
    print(line.rstrip())
check(header | loop | load | rows,{
    0x3c19486:"neg rdx",0x3c19499:"jno 0x3c194c9",
    0x3c1949b:"mov rcx, qword ptr [rax + 0xa8]",0x3c194ae:"je 0x3c194b7",
    0x3c194b0:"mov rdi, qword ptr [rax + 0xb8]",0x3c194b7:"mov rax, qword ptr [rax + 0xb0]",
    0x3c19558:"mov qword ptr [rsp + 0x60], rdi",0x3c19573:"call 0x37c6220",
    0x3c1957b:"jne 0x3c195d0",0x3c195d0:"mov r13, qword ptr [rdx]",
    0x37c6221:"mov rax, qword ptr [rdi + 0x40]",0x37c6228:"je 0x37c6263",
    0x37c624b:"movzx esi, word ptr [rax + 0x272]",0x37c6290:"mov rax, qword ptr [rax + 0x278]",
    0x37c6320:"mov rsi, qword ptr [rax + 0x210]",0x37c6333:"movzx ecx, word ptr [rax + 0x270]",
    0x37c634b:"lea rax, [rsi + rcx*8]",0x37c634f:"add rax, 0x280",
    0x37c63f5:"add rax, 0x218",0x37c63fb:"lea rdx, [rcx + rcx*2]",
    0x37c63ff:"shl rdx, 4",0x37c6403:"add rdx, rsi",
    0x37c6412:"mov qword ptr [rdi + 0x18], r9"})

def disp(addr):
    return rows[addr].operands[-1].mem.disp

stride = (1 + rows[0x37c63fb].operands[-1].mem.scale) << rows[0x37c63ff].operands[-1].imm
scale = rows[0x37c634b].operands[-1].mem.scale
right = rows[0x37c634f].operands[-1].imm
assert right == disp(0x37c6290) + scale
assert disp(0x37c6320) == stride * 11

def cursor(height, degree):
    # Breadth-first allocation IDs start at one. Compare an iterative cursor
    # to Rust's recursive traversal. All unused payload words are poison.
    n = (degree**(height+1)-1)//(degree-1)
    blocks = {}
    for address in range(1,n+1):
        node = blocks[address] = bytearray([255])*0x2d8
        def put(pos,value,size=8):
            node[pos:pos+size] = value.to_bytes(size,"little")
        parent, edge = divmod(address-2,degree)
        put(0x210,parent+1)
        put(0x270,edge,2)
        put(0x272,degree-1,2)
        for i in range(degree):
            if i < degree-1:
                put(i*48,address*100+i)
            if (address-1)*degree+2 <= n:
                put(0x278+i*8,(address-1)*degree+2+i)
    addr, index = 1, 0
    def get(off,size=8):
        return int.from_bytes(blocks[addr][off:off+size],"little")
    for _ in range(height):
        addr = get(disp(0x37c6290))
    seen = set()
    total = 0
    for _ in range(n*(degree-1)):
        depth = 0
        while index >= get(disp(0x37c624b),2):
            index,addr = get(disp(0x37c6333),2),get(disp(0x37c6320))
            depth += 1
        assert (addr,index) not in seen
        seen.add((addr,index))
        total += get(stride*index)
        if depth:
            addr,index = get(right+index*scale),0
            for _ in range(depth-1):
                addr = get(disp(0x37c6290))
        else:
            index += 1
    return len(seen),total

actual = common["run_probe"]("""
use referral::volume::*;
use std::collections::BTreeMap;
fn put(b:&mut [u8],off:usize,x:usize){
    b[off..off+8].copy_from_slice(&x.to_le_bytes());
}
fn main(){
    for h in 0..=3 {
        for d in 6usize..=12 {
            let mut nodes=BTreeMap::new();
            let mut queue=vec![(1usize,0usize,0usize,h)];
            let mut next=2;
            while let Some((addr,parent,edge,depth))=queue.pop(){
                let mut b=vec![255;728];
                put(&mut b,528,parent);
                b[624..626].copy_from_slice(&(edge as u16).to_le_bytes());
                b[626..628].copy_from_slice(&((d-1) as u16).to_le_bytes());
                for i in 0..d-1 {put(&mut b,48*i,100*addr+i);}
                if depth>0 {
                    for i in 0..d {
                        put(&mut b,632+8*i,next);
                        queue.insert(0,(next,addr,i,depth-1));
                        next+=1;
                    }
                }
                nodes.insert(addr,b);
            }
            let memory:Allocations=nodes.iter().map(|(&a,b)|(a as u64,&b[..])).collect();
            let mut row=[0;192];
            put(&mut row,160,1<<63);
            put(&mut row,168,1);
            put(&mut row,176,h);
            put(&mut row,184,nodes.len()*(d-1));
            println!("{}",total(&row,&memory).unwrap());
        }
    }
}
""")
values = list(map(int,actual.splitlines()))
assert len(values)==28
count=0
for h in range(4):
    for d in range(6,13):
        entries, expected = cursor(h,d)
        observed = values.pop(0)
        print("height",h,"degree",d,"entries",entries,"cursor",expected,"Rust",observed)
        assert observed == expected
        count += entries
print("28 matched trees, total entries",count)
