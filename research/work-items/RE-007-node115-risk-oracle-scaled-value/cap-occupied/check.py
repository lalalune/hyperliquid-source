"""RE-007 #3916. Occupied cap insert on a full height-one tree."""
import sys
import hashlib
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "cap-leaf-split"))
from replay import blob, sp, callers, helper, image, record, seen, x


def replace(caller, insert, key, old, tag, patches=None):
    cpu = x.Machine(image, patches)
    cpu.real = {insert, helper}
    mem = cpu.memory
    mem.statics[0x64e7ca0] = helper
    put, read = mem.write, mem.read
    stack = x.STACK_TOP-0x500
    table = stack+0xf0
    book = x.HEAP_BASE
    root = book+0x9000
    for i, word in enumerate((1 << 63, root, 1, 143)):
        put(table+8*i, 8, word)
    for off, val in [(0xf0, 1 << 63), (0xf8, 0), (0x108, 0),
                     (0x150, book+0x200), (0x158, 144), (0x220+key*96, 1)]:
        put(book+off, 8, val)
    put(root+274, 2, 11)
    for j in range(12):
        leaf = root+512*(j+1)
        put(root+280+8*j, 8, leaf)
        put(leaf+176, 8, root)
        put(leaf+272, 2, j)
        put(leaf+274, 2, 11)
    slots = {}
    for k in range(1, 144):
        q, r = divmod(k, 12)
        node, i = (root+512*(q+1), r-1) if r else (root, q-1)
        put(node+184+8*i, 8, k)
        addr = slots[k] = node+16*i
        put(addr, 8, old if k == key else k % 2)
        put(addr+8, 8, 2000000+k)
    offset = slots[key]-root
    expected = bytearray(mem.bytes_at(root, 13*512))
    expected[offset:offset+16] = tag.to_bytes(8, "little")+int(1000000).to_bytes(8, "little")
    header = mem.bytes_at(table, 32)
    regs = cpu.regs
    regs[x.RSP], regs[x.R12], regs[x.R15] = stack, book, key
    regs[x.R14], regs[x.RBP] = tag, 1000000
    pc = caller+0x2bd
    trace = []
    for _ in range(800):
        if pc == caller+0x3a5:
            break
        trace.append(pc)
        if not patches:
            seen.add(pc)
        pc = cpu.step(x.decode(cpu.read_code, pc))
    else:
        raise AssertionError("step limit")
    assert [p for p in trace if p in cpu.real] == [helper]*tag+[insert]
    assert trace.count(insert+0x379) == int(key % 12 != 0)
    assert regs[x.RSP] == stack and mem.bytes_at(table, 32) == header
    assert (regs[x.RAX], regs[x.RDX]) == (old, 2000000+key), ("return", regs[x.RAX], regs[x.RDX])
    assert mem.bytes_at(root, 13*512) == expected, "tree"
    rows = " ".join(f"{k}:{read(a+8, 8) if read(a, 8) else 0}" for k, a in slots.items())
    return f"{key} {old} {tag} {regs[x.RDX] if regs[x.RAX] else 0} {rows}"


def compile_probe(packet):
    crate = Path("src/node115-risk-oracle-scaled-value")
    for i in range(2):
        out = Path("work/i3916/occupied")/str(i)
        sp.run(["cargo","build","--release","--offline","--locked","--lib","--manifest-path",crate/"Cargo.toml","--target-dir",out],check=True)
        lib = out/"release/libnode115_risk_oracle_scaled_value.rlib"
        sp.run(["rustc","--edition=2021","-O",packet/"probe.rs","--extern",f"node115_risk_oracle_scaled_value={lib}","-o",out/"probe"],check=True)
        got = sp.check_output([out/"probe"],text=True).splitlines()
        current = hashlib.sha256(lib.read_bytes()).hexdigest(),got
        if i:
            assert current == first
        first = current
        print("archive",i,current[0])
    assert len(got) == 143*4
    return got


lines = compile_probe(here)
for caller, (insert, _, _) in callers:
    for n, line in enumerate(lines):
        key, combo = divmod(n, 4)
        old, tag = divmod(combo, 2)
        got = replace(caller, insert, key+1, old, tag)
        assert got == line
        print(hex(caller), *got.split()[:4], *[hashlib.sha256(s.encode()).hexdigest() for s in (got, line)])
    for delta, opcode, change, reason in [(0x396, "488b5108", 0, "return"),
                                           (0x39d, "48897108", 0, "tree")]:
        pc = insert+delta
        assert blob[image.offset(pc):image.offset(pc)+4].hex() == opcode
        try:
            replace(caller, insert, 132, 1, 1, {pc+3: change})
        except AssertionError as err:
            assert (err.args[0] if reason == "tree" else err.args[0][0]) == reason
            print("control", hex(pc), opcode, "disp8 -> 0", err)
        else:
            raise AssertionError("missed control")
record()
