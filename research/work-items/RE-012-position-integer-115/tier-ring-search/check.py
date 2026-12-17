"""Static comparison of complete helper graphs. Never execute input bytes."""
import capstone as cs
from pathlib import Path
from subprocess import check_output
from hashlib import sha256
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
unit = Path("src/node115-position-integer/tier_search.rs")
node = Path("artifacts/node/115/hl-node")
start, end = 0x4556c50, 0x4556d6b
symbol = "position_tier_search"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)


def run(*args):
    return check_output(args, text=True)


def digest(data):
    return sha256(data).hexdigest()


def decode(body, va, show):
    result = {}
    for ins in md.disasm(body, va):
        if show:
            print(f"{ins.address:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
        result[ins.address] = ins
    assert sum(i.size for i in result.values()) == len(body)
    return result


def compare(target, built, show=False):
    graphs = decode(target, start, show), decode(built, 0, show)
    visited = [set(), set()]

    def step(side, pc):
        graph = graphs[side]
        seen = set()
        while True:
            assert pc in graph and pc not in seen
            seen.add(pc)
            visited[side].add(pc)
            i = graph[pc]
            nxt = pc + i.size
            if i.mnemonic == "nop":
                pc = nxt
            elif i.mnemonic == "jmp":
                pc = int(i.op_str, 0)
            elif i.mnemonic.startswith("j"):
                return pc, i.mnemonic, (nxt, int(i.op_str, 0))
            else:
                return pc, bytes(i.bytes), (() if i.mnemonic == "ret" else (nxt,))

    todo, pairs = [(start, 0)], set()
    while todo:
        a, b = todo.pop()
        x, op, edges = step(0, a)
        y, other, successors = step(1, b)
        assert op == other and len(edges) == len(successors), (hex(x), hex(y))
        if (x, y) not in pairs:
            pairs.add((x, y))
            todo.extend(zip(edges, successors))
    for used, graph in zip(visited, graphs):
        assert used == graph.keys()
    if show:
        print("visited target/source, paired states", *map(len, visited), len(pairs))
        print("VA:offset", " ".join(f"{x:x}:{y:x}" for x,y in sorted(pairs)))


image = node.read_bytes()
assert digest(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115", digest(image), "capstone", cs.__version__)
for tool in ["rustc", "python3", "readelf", "objcopy", "nm"]:
    print(run(tool, "--version").splitlines()[0])
for f in (unit, here / "driver.rs"):
    print(f.name, digest(f.read_bytes()))
text = next(l for l in run("readelf","-SW",node).splitlines() if " .text " in l)
print(text.rstrip())
va, off, size = (int(v,16) for v in text.split()[3:6])
assert va <= start < end <= va+size
frames = run("readelf","-wf",node)
for lo,hi in [(start,end),(0x3c43150,0x3c432f4)]:
    print(next(l for l in frames.splitlines() if f"pc={lo:016x}..{hi:016x}" in l))
target = image[start-va+off:end-va+off]
decode(image[0x3c43217-va+off:0x3c4326b-va+off],0x3c43217,True)
with TemporaryDirectory() as tmp:
    out = Path(tmp)
    obj, raw = out/"tier.o", out/"code"
    for opt in [0,3]:
        args = ["rustc","--edition=2021",f"-Copt-level={opt}"]
        lib = out/"libtier_search.rlib"
        run(*args,"--crate-type=rlib",unit,"-o",lib)
        run(*args,"--extern",f"tier_search={lib}",here/"driver.rs","-o",out/"driver")
        print(opt,run(out/"driver").strip())
    for n in range(2):
        run(*args,"--crate-type=lib","--emit=obj",unit,"-o",obj)
        syms = run("nm","-S",obj).strip()
        assert syms.split()==["0000000000000000","000000000000011d","T",symbol]
        rel = run("readelf","-rW",obj)
        assert ".rela.text" not in rel
        print(syms,rel.strip(),sep="\n")
        run("objcopy","-O","binary","-j",".text."+symbol,obj,raw)
        built = raw.read_bytes()
        print("target/source",len(target),digest(target),len(built),digest(built))
        if n:
            assert built == previous
        previous = built
    compare(target,built,True)
    for pos in [0x34,0x42,0x70,0x75,0x95,0xfc,0x101]:
        bad = bytearray(built)
        bad[pos] ^= 1
        try:
            compare(target,bytes(bad))
        except AssertionError as error:
            print("rejected source offset",hex(pos),repr(error))
        else:
            raise ValueError(pos)
