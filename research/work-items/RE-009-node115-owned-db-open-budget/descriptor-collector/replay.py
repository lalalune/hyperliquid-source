"""Static #115 collector analysis. Execute only the independent Rust probe."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

assert __debug__
q = Path(__file__).resolve().parent
src = Path("src/node115-owned-db-open")
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(q.parent/"retained-options/replay.py"))
raw, fde, extent, cs = (r[k] for k in ("raw", "fde", "extent", "cs"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("node115", r["sha"](raw), "capstone", cs.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
a = 0x5b9ae60
code = {}
for start in [0x5828160, a, 0x5963a10, 0x5b21a70, 0x5b26910]:
    data = extent(start)
    print("FDE", hex(start), tuple(map(hex, fde[start])), r["sha"](data))
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    for i in ins:
        if start == 0x5828160 and not 0x5828203 <= i.address <= 0x5828228:
            continue
        code[i.address] = i
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def check_edges(c):
    for site, dest in [(0x5828228, a), (0x5b9b07c, 0x5963a10),
                       (0x5b9b0ad, 0x5b21a70), (0x5b9b0b7, 0x5b26910),
                       (0x5b9b0d0, 0x5b21a70), (0x5b9b0d8, 0x63f0a50),
                       (0x5b2693d, 0x5b21a70), (0x5b2698d, 0x5b21a70)]:
        assert c[site].mnemonic == "call" and c[site].op_str == hex(dest)
    for site, slot, dest in [(0x5b9aed8, 0x64df480, 0x6355830),
                             (0x5b9aebe, 0x64df498, 0x141e264),
                             (0x5b9b0be, 0x64df4c0, 0x1680cab),
                             (0x5b9b0dd, 0x64df4c0, 0x1680cab),
                             (0x5b269a8, 0x64df4a0, 0x635de30)]:
        i = c[site]
        assert i.mnemonic == "call" and site+i.size+i.operands[0].mem.disp == slot
        assert r["slots"][slot] == dest
        if c is code: print("relative", hex(site), hex(slot), hex(dest))


check_edges(code)
table = fde[a][2]
assert raw[table:table+5] == bytes.fromhex("ff9b21011c")
print("LSDA", hex(table), raw[table:table+40].hex())
stream = iter(raw[table+5:table+33])


def uleb():
    value = shift = 0
    for b in stream:
        value |= (b & 127) << shift
        if b < 128:
            return value
        shift += 7
    raise ValueError("truncated")


rows = [tuple(uleb() for _ in range(4)) for _ in range(5)]
assert not list(stream)
for site, pad in [(0x5b9aebe, 0x5b9b0c4), (0x5b9b07c, 0x5b9b09f),
                  (0x5b9b0ad, 0x5b9b0be), (0x5b9b0b7, 0x5b9b0dd),
                  (0x5b9b0d0, 0x5b9b0dd)]:
    assert [a+p for b, n, p, _ in rows if a+b <= site < a+b+n] == [pad]
    print("landing", hex(site), hex(pad))
assert code[0x5b9b06f].op_str == "ecx, 8"
assert code[0x5b9b074].op_str == "r8d, 0x20"
assert code[0x5b9b07a].op_str == "esi, esi"


def sizes(c, tag, n, present):
    # Evaluate both size hints with the same iterator, using the encoded
    # discriminants and shifts. A null start denotes a fused tail.
    assert 0 <= tag <= 3 and (present or not n)
    def imm(site, op):
        i = c[site]
        assert i.mnemonic == op
        return i.operands[-1].imm
    def hint(gate, empty, first, second):
        fused = tag == imm(gate, "cmp")
        head = int(not fused and tag != imm(empty, "cmp"))
        return head + ((64*n >> imm(first if fused else second, "shr")) if present else 0)
    cap = hint(0x5b9ae7a, 0x5b9ae95, 0x5b9ae8c, 0x5b9aea9)
    need = hint(0x5b9af29, 0x5b9af48, 0x5b9af40, 0x5b9af5c)
    assert c[0x5b9af63].op_str == "rdx, r12"
    assert c[0x5b9af66].mnemonic == "ja" and need == cap
    assert c[0x5b9af77].mnemonic == "ja"
    length = int(tag <= imm(0x5b9af73, "cmp")) + (64*n >> imm(0x5b9afaf, "shr"))
    assert length == cap
    return cap, cap << imm(0x5b9aed1, "shl")


for tag in range(4):
    for n in [0, 1, 2, 127, (2**63-1)//64]:
        assert sizes(code, tag, n, True) == (n+(tag < 2), (n+(tag < 2))*32)
    assert sizes(code, tag, 0, False) == sizes(code, tag, 0, True)
for site in [0x5b9aea9, 0x5b9af5c, 0x5b9afaf, 0x5b9b07c, 0x5b9b0b7, 0x5b9b0d0]:
    b = bytearray(code[site].bytes)
    b[-1] ^= 1
    bad = {**code, site: next(md.disasm(b, site))}
    try:
        check_edges(bad)
        sizes(bad, 1, 8, True)
    except AssertionError:
        print("rejected", hex(site))
    else:
        raise ValueError(site)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libnode115_owned_db_open.rlib"
    exe = Path(tmp)/"probe"
    for level in ("0", "3"):
        rust = ["rustc", "--edition=2021", "-Copt-level="+level]
        sp.run(rust+["--crate-name=node115_owned_db_open", "--crate-type=rlib",
                     src/"lib.rs", "-o", lib], check=True)
        sp.run(rust+[q/"probe.rs", "--extern", f"node115_owned_db_open={lib}",
                     "-o", exe], check=True)
        out = sp.check_output([exe])
        layout, *cases = out.decode().splitlines()
        assert layout == "layout 32 64 0 32 40"
        for line in cases:
            count, block, front, back, cap, length, *ids = map(int, line.split())
            end = max(0, count+1-back)
            expected = list(range(front, end))
            tag = block if front == 0 and end else 3
            want, size = sizes(code, tag, max(0, end-max(1, front)), True)
            assert cap == length == want and size == length*32 and ids == expected
        print(level, layout, len(cases), "matched", hashlib.sha256(out).hexdigest())
        if level == "3":
            for line in sp.check_output(["nm", "-S", exe], text=True).splitlines():
                if "probe6gather" in line or ("SpecFromIter$" in line and "from_iter" in line):
                    print("exploratory", "wrapper" if "probe6gather" in line else "SpecFromIter", int(line.split()[1], 16), "target", len(extent(a)))
