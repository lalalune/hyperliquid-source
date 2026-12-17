"""#115 tree cursor versus independent stack traversal."""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "position-scan-base"))
from replay import compare, inspect_target, run, target

inspect_target([
    (0x2f06431, 0x2f06475, "91e3731a46128b6d1df1ca31e0ba3416d1fcb0e1309d5570f89d0cd3497018b2", 0x2f06431),
    (0x2f06504, 0x2f065d6, "874a253bd5c0162ef880309d68d49270f1e06299e70eef1fe67c5f3ad0764629", 0x2f06504),
    (0x2f07550, 0x2f07754, "bd6168859f5dd1cb6129b3c542de20d9e88065b11249160d18c5991a7484862b", 0x2f07550),
    (0x2ee4dc0, 0x2ee4fb3, "8fcd0a97be909fc8fe595ab35c8b68e40ef62dced7dfc83c8024b4ac4f46355b", 0x2ee4dc0),
    (0x2ee5013, 0x2ee5209, "e616bff8ef5a77929f9e1005b721c1716c78adcbcf083f64ef1bdc775853fd51", 0x2ee5013),
    (0x2ee523c, 0x2ee5260, "b019ba2e46999548bbeff3c0bcc898a66122ef7d9760b23b7b984043e0a1557d", 0x2ee523c),
])
frames = run("readelf", "-wf", target).splitlines()
for pair in ["2f07550..0000000002f07754", "2ee49a0..0000000002ee54e3"]:
    record, = [s for s in frames if "pc=000000000"+pair in s]
    print(record)
from replay import src, sha
for name in ["tree.rs", "rows.rs"]:
    print(name, sha((src/name).read_bytes()))

# Node ids stand in for non-null addresses. Keys numbered in order.
def fixture(height, width, seed):
    nodes = {}
    serial = 0
    def build(h, parent, edge):
        nonlocal serial
        addr = len(nodes)+1
        n = width if not parent else 5 + (seed+addr) % 7
        raw = nodes[addr] = bytearray([0xcd])*0x228
        struct.pack_into("<Q",raw,0x160,parent)
        struct.pack_into("<HH",raw,0x1c0,edge,n)
        for i in range(n+1):
            if h:
                struct.pack_into("<Q",raw,0x1c8+i*8,build(h-1,addr,i))
            if i < n:
                serial += 1
                struct.pack_into("<Q",raw,0x168+8*i,serial*10000+seed)
                struct.pack_into("<QB",raw,32*i+16,(serial*0x9e3779b97f4a7c15+seed)%2**64,
                                 (serial+seed)%256)
        return addr
    build(height,0,0)
    return nodes,serial

# Follow the target's saved leaf and index, ascending through parent links.
def cursor(nodes, height, count):
    def load(p,off,fmt="Q"):
        return struct.unpack_from("<"+fmt,nodes[p],off)[0]
    leaf = 1
    for _ in range(height):
        leaf = load(leaf,0x1c8)
    index = 0
    for _ in range(count):
        p, i, up = leaf, index, 0
        while i >= load(p,0x1c2,"H"):
            i = load(p,0x1c0,"H")
            p = load(p,0x160)
            up += 1
        if up:
            leaf = load(p,0x1d0+8*i)
            for _ in range(up-1):
                leaf = load(leaf,0x1c8)
            index = 0
        else:
            index += 1
        yield load(p,0x168+8*i), load(p,32*i+16,"q"), load(p,32*i+24,"B")

cases = {}
rows = separated = 0
for height in range(4):
    for width in (1,2,5,11):
        for seed in (0,255):
            nodes,n = fixture(height,width,seed)
            result = list(cursor(nodes,height,n))
            assert [r[0] for r in result] == [(i+1)*10000+seed for i in range(n)]
            rows += n
            leaf_keys = {struct.unpack_from("<Q",node,0x168+8*i)[0] for node in nodes.values() if node[0x1c8:] == bytes([0xcd])*96 for i in range(node[0x1c2])}
            separated += int(any(key not in leaf_keys for key,_,_ in result))
            blob = b"".join(nodes.values()).hex()
            cases[height,n,blob] = " ".join(
                f"{key}/{result[j+1][0] if j+1<n else '*'}/{word}/{byte}"
                for j,(key,word,byte) in enumerate(result))
            if height==1 and width==1 and seed==0:
                for offset in [0x160,0x1c0]:
                    bad = bytearray.fromhex(blob)
                    bad[0x228+offset] ^= 1
                    cases[height,n,bad.hex()] = "invalid"
print("valid",32,"rows",rows,"leaf-only mismatches",separated,"link controls",2)
compare("lib.rs", r"""
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let height = args.next().unwrap().parse().unwrap();
        let count = args.next().unwrap().parse().unwrap();
        let blob = args.next().unwrap();
        let bytes: Vec<_> = (0..blob.len()).step_by(2)
            .map(|i| u8::from_str_radix(&blob[i..i+2],16).unwrap()).collect();
        let nodes: Vec<_> = bytes.chunks_exact(0x228).collect();
        let Some(rows) = candidate::tree_rows(1,height,count,
            |addr| nodes.get(addr as usize - 1).copied()) else {
            println!("invalid"); continue;
        };
        println!("{}", rows.iter().map(|r| {
            let upper = match r.tag {0=>"*".into(),1=>r.upper.to_string(),_=>panic!()};
            format!("{}/{}/{}/{}",r.lower,upper,r.word_10,r.byte_18)
        }).collect::<Vec<_>>().join(" "));
    }
}
""", cases)
