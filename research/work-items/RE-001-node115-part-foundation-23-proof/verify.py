"""Offline comparison of ordered key loads and both result registers."""
import hashlib
import mmap
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/node115-wrapped-u64-search"
sys.path.insert(0, str(HERE.parent / "RE-001-wrapped-u64-search-115"))
import native as n
from native import cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")


class Trace(n.Machine):
    def bounds(self, a, size):
        super().bounds(a, size)
        if self.record and a in self.live:
            if not (size == 8):
                raise AssertionError()
            self.offsets.append(a - n.DATA)


def reference(image, start, end, stride, cap, head, keys, query):
    live = {n.DATA + stride * ((head + i) % cap): k for i, k in enumerate(keys)}
    m = Trace(image, live)
    m.offsets = []
    for i, word in enumerate([cap, n.DATA, head, len(keys)]):
        m.store(n.OBJ + 8*i, 8, word)
    for addr, key in live.items():
        m.store(addr, 8, key)
    if keys:
        m.store(n.QUERY, 8, query)
    m.store(n.SP, 8, cpu.RETURN_MARK)
    m.set_reg(cpu.RDI, n.OBJ)
    m.set_reg(cpu.RSI, n.QUERY)
    m.set_reg(cpu.RSP, n.SP)
    m.record = True
    try:
        m.run(start)
    except cpu.Done:
        if not (start < m.pc <= end and image.fetch(m.pc-1).key == 0xc3):
            raise AssertionError()
        if not (m.get(cpu.RSP, 64) == n.SP+8):
            raise AssertionError()
    else:
        raise AssertionError("missing RET")
    return f"{m.get(cpu.RAX,64)} {m.get(cpu.RDX,64)} {m.offsets}", m.seen


def inspect(image, lo, hi, site):
    v = image.view
    if not (v.fde(lo) == (lo, hi)):
        raise AssertionError()
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    a, b = v.fde(site)
    call = next(i for i in dis.disasm(v.read(a, b-a), a) if i.address == site)
    if not (call.mnemonic == "call" and call.bytes[0] == 0xe8 and call.operands[0].imm == lo):
        raise AssertionError()
    print(f"caller {a:#x}..{b:#x} {site:#x} {call.bytes.hex()} call {lo:#x}")
    body = v.read(lo, hi-lo)
    ins = list(dis.disasm(body, lo))
    starts = {i.address for i in ins}
    if not (sum(i.size for i in ins) == len(body)):
        raise AssertionError()
    print(f"FDE {lo:#x}..{hi:#x}", len(body), len(ins), hashlib.sha256(body).hexdigest())
    for i in ins:
        if not (not i.group(cs.CS_GRP_CALL)):
            raise AssertionError()
        if i.group(cs.CS_GRP_JUMP):
            if not (i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts):
                raise AssertionError()
        if i.mnemonic in ("cmp", "mov") and "ptr [" in i.op_str or i.mnemonic in ("cmova", "je"):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return starts


def cases():
    yield 5, 0, [4]*5, 0
    yield 0, 0, [], 1
    for cap in (1, 2, 3, 5, 8, 17, 32, 33, 56, 65, 129):
        for head in sorted({0, 1, cap//2, cap-1, cap, 2*cap-1}):
            first = cap - head % cap
            for length in sorted({0, 1, first, min(first+1, cap), cap-1, cap}):
                keys = [(1 << 63) + 2*(i//3) for i in range(length)]
                for query in sorted({0, n.MASK, 1 << 63, (1 << 63)+1,
                                     (1 << 63)+2*(first//3), (1 << 63)+2*(length//4)}):
                    yield cap, head, keys, query


def check(image, tmp):
    lib = tmp / "libsearch.rlib"
    exe = tmp / "driver"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    subprocess.run(rust + ["--crate-name=node115_wrapped_u64_search", "--crate-type=rlib",
                           SRC/"lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [HERE/"driver.rs", "--extern", f"node115_wrapped_u64_search={lib}",
                           "-o", exe], check=True)
    for (lo, hi, stride), site in zip(n.FAMILIES, (0x2eedcf9, 0x368afc0), strict=True):
        starts = inspect(image, lo, hi, site)
        seen, inputs, expected = set(), [], []
        for cap, head, keys, q in cases():
            row, visited = reference(image, lo, hi, stride, cap, head, keys, q)
            inputs.append(" ".join(map(str, [stride, cap, head, len(keys), q, *keys])))
            expected.append(row)
            seen.update(visited)
            if (cap, head, len(keys), q) in [(33, 65, 2, n.MASK), (5, 0, 5, 0),
                                            (65, 32, 65, n.MASK)]:
                print("cap head len query =>", cap, head, len(keys), q, "=>", row)
        if not (seen == starts):
            raise AssertionError((starts-seen, seen-starts))
        output = subprocess.check_output([exe], input="\n".join(inputs)+"\n", text=True)
        for k, (actual, want) in enumerate(zip(output.splitlines(), expected, strict=True)):
            if not (actual == want):
                raise AssertionError((inputs[k], actual, want))
        print("matched", len(inputs), "visited", len(seen), "output sha256",
              hashlib.sha256(output.encode()).hexdigest())
        # Change only the actual shift/scale in the contiguous span loop.
        original = image.data
        image.data = mmap.mmap(image.view.file.fileno(), 0, access=mmap.ACCESS_COPY)
        try:
            addr, old, new = ((0x2ee0722, 5, 6) if stride == 32 else (0x45518ef, 56, 112))
            pos = image.view.offset(addr)
            if not (image.data[pos] == old):
                raise AssertionError()
            image.data[pos] = new
            image.cache.clear()
            args = (lo, hi, stride, 5, 0, [4]*5, 0)
            changed, _ = reference(image, *args)
        finally:
            image.data.close()
            image.data = original
            image.cache.clear()
        clean, _ = reference(image, *args)
        if not (clean == output.splitlines()[0]):
            raise AssertionError()
        if not (clean.split()[:2] == changed.split()[:2] and clean != changed):
            raise AssertionError()
        print("COW", hex(addr), old, "->", new, "trace mismatch", clean, "vs", changed)


if __name__ == "__main__":
    im = n.Image()
    try:
        if not (hashlib.sha256(im.data).hexdigest() == SHA):
            raise AssertionError()
        print("RE-001 #115", SHA, "Capstone", cs.__version__, sys.version.split()[0])
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
            check(im, Path(folder))
    finally:
        im.close()
