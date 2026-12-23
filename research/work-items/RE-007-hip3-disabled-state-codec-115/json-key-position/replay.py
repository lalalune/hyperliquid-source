"""Compose the two validated key CFGs with a bounded position model."""
from pathlib import Path
import contextlib
import io
import runpy
import subprocess as sp

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    base = runpy.run_path(str(here.parent / "json-key-cursor/replay.py"))
print(*log.getvalue().splitlines()[:3], sep="\n")
img, fde, md = (base[k] for k in ("img", "fde", "md"))
work = Path("work/regposition")
work.mkdir(exist_ok=True)


def code(start):
    raw = img.read(start, fde[start]-start)
    ins = {i.address-start: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    print("FDE", hex(start), hex(fde[start]))
    for i in ins.values():
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    return ins


def edge(ins, off, dest):
    i = ins[off]
    assert i.operands[0].imm == dest
    print("edge", hex(i.address), hex(dest), i.bytes.hex())


def slot(i, addr):
    assert i.address+i.size+i.disp == addr


slots = img.relative_addends([0x64df4a0, 0x64e0b08, 0x64eb010, 0x64eb018])
for addr, (_, dest) in slots.items():
    print("slot", hex(addr), hex(dest))
assert slots[0x64df4a0][1] == 0x635de30
assert slots[0x64e0b08][1] == 0x5c54800
ctor = code(0x5c54800)
assert ctor[0x15].disp == 24 and ctor[0x1a].disp == 32
assert ctor[0x1f].operands[1].imm == 40
pos = code(0x5c56920)
slot(pos[0x1a], 0x64eb010)
slot(pos[0x5c], 0x64eb018)
lf = pos[0x24].operands[1].imm
assert lf == pos[0x66].operands[1].imm == 10
assert [pos[i].mnemonic for i in (0x70, 0x75)] == ["inc", "sub"]
for start, fix, err, peek in [(0x1df0260, 0x2cf8390, 0x1d77b20, 0x1d75420),
                              (0x3f7d8b0, 0x4671240, 0x3ef3450, 0x3ef1a90)]:
    key = code(start)
    edge(key, 0x17a, fix)
    edge(key, 0x10d, peek)
    repair = code(fix)
    assert repair[7].disp == 24 and repair[7].operands[1].imm == 0
    assert repair[12].mnemonic == "jne"
    edge(repair, 12, fix+47)
    edge(repair, 20, err)
    for off in (28, 61):
        assert repair[off].operands[1].imm == 40
        slot(repair[off+10], 0x64df4a0)
    direct, look = code(err), code(peek)
    edge(direct, 22, 0x5c56920)
    edge(look, 38, 0x5c56920)
    assert look[17].mnemonic == "inc" and look[31].mnemonic == "cmovae"
    slot(direct[40], 0x64e0b08)
    slot(look[56], 0x64e0b08)

cases = []
for prefix in (b"{", b"x\r\n\n  {", "é{".encode(), b"x"*65+b"\n{"):
    for b, status in zip(base["cases"], base["out"][0], strict=True):
        kind, consumed = status.split()
        for old in ([0, 9] if kind == "decoder" else [0]):
            cases.append((prefix+b, len(prefix), kind, len(prefix)+int(consumed), old))


def model(item, peek=True, sep=lf, preserve=True):
    data, _, kind, cur, old = item
    if kind.startswith("ok"):
        return f"{cur} 0 0"
    if old and preserve:
        return f"{cur} {old} 77"
    end = min(len(data), cur + int(peek and kind.startswith("err")))
    needle = bytes([sep])
    start = data.rfind(needle, 0, end)+1
    return f"{cur} {data[:start].count(needle)+1} {end-start}"


wire = "".join(f"{i},{old},{b.hex()}\n" for b, i, _, _, old in cases)
expected = list(map(model, cases))
for opt in ("0", "3"):
    flags = ["rustc", "--edition=2021", "-Copt-level="+opt]
    lib = work / "libcodec.rlib"
    sp.run(flags+["--crate-name=codec", "--crate-type=rlib", base["src"], "-o", lib], check=True)
    sp.run(flags+[here/"probe.rs", "--extern", f"codec={lib}", "-o", work/"probe"], check=True)
    got = sp.check_output([work/"probe"], input=wire, text=True).splitlines()
    assert got == expected
    print("opt", opt, "cursor/line/column matched", len(got))
for change in (dict(peek=False), dict(sep=13), dict(preserve=False)):
    failures = sum(model(case, **change) != e for case, e in zip(cases, expected))
    assert failures
    print("model mutation", change, "mismatches", failures)
