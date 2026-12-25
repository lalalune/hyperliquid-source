"""Static strict-mode paths, using the sibling signed-table oracle."""
from pathlib import Path
import subprocess as sp
import runpy

base = runpy.run_path(str(Path(__file__).resolve().parents[1]/"json-hex-unit/replay.py"))
src, code, edge, unit = [base[k] for k in ("src", "code", "edge", "model")]
work = Path("work/regstrict")
work.mkdir(exist_ok=True)
reader = code(0x5c56b60)
assert reader[0x42].op_str == "esi, 1"
edge(reader, 0x4a, 0x5c55f50)
dispatch = code(0x5c55f50)
edge(dispatch, 0x1b5, 0x5c56110)
u = code(0x5c56110)
edge(u, 0x20, 0x5c571d0)
edge(u, 0x119, 0x5c571d0)
edge(u, 0x3c3, 0x5c566b0)


def imm(va):
    return u[va-0x5c56110].operands[-1].imm


bad, missing = imm(0x5c564c0), imm(0x5c56508)
mask, low = imm(0x5c56150), imm(0x5c56155)
bias, limit = imm(0x5c56169), imm(0x5c56171)
prefix = bytes([imm(0x5c561de), imm(0x5c5620a)])
eof = imm(0x5c562ba)
assert eof == imm(0x5c562f4)
offset, boundary = u[0x12f].disp, imm(0x5c5624a)
combine, shift, plane = imm(0x5c56435), imm(0x5c56440), imm(0x5c56456)
names = [b"Na", b"UserDisabled", b"ValidatorDisabled", b"m"]


def model(data, cutoff=boundary, advance=True, scale=shift):
    i = 2
    out = bytearray()

    def error(status):
        return f"{i} {data[:i].count(10)+1} {i-data.rfind(bytes([10]),0,i)-1} {status}"

    def read():
        nonlocal i
        size, value = map(int, unit(data[i:i+4]).split())
        i += size
        return value

    while data[i:i+2] == prefix:
        i += 2
        first = read()
        if first < 0:
            return error(-first)
        if first & mask == low:
            return error(bad)
        if (first+bias) & 65535 >= limit:
            for byte in prefix:
                if i == len(data):
                    return error(eof)
                if data[i] != byte:
                    i += advance
                    return error(missing)
                i += 1
            last = read()
            if last < 0:
                return error(-last)
            if (last+offset) & 65535 <= cutoff:
                return error(bad)
            first = plane + (((first+combine) & 65535) << scale) + ((last+u[0x333].disp) & 65535)
        out.extend(chr(first).encode())
    assert data[i:] == b'":'
    i += 1
    if out in names:
        return f"{i+1} ok{names.index(out)}"
    tick = bytes([96])
    return error((b"unknown variant "+tick+out+tick+b", expected one of "
                  + tick+(tick+b", "+tick).join(names)+tick).hex())


def esc(n):
    return prefix+f"{n:04x}".encode()


def key(body):
    return b'{"'+body+b'":'


cases = [key(b"".join(map(esc,name))) for name in names]
cases.extend(key(esc(n)) for n in range(65536))
cases.extend(key(esc(0xd800)+esc(n)) for n in range(65536))
for n in range(1024):
    cases.append(key(esc(0xd800+n)+esc(0xdfff-n)))
for head in (b"",esc(0xdbff)):
    for part in (b"",b"0",b"00",b"000",b"000g",b"0\n00", "000é".encode()):
        cases.append(b'{"'+head+prefix+part)
for part in (b"",b"\\",b"x",b"\\x",b"\n",b"\\\n","é".encode()):
    cases.append(b'{"'+esc(0xd800)+part)
expected = list(map(model, cases))
wire = "".join(b.hex()+"\n" for b in cases)
for opt in ("0", "3"):
    flags = ["rustc", "--edition=2021", "-Copt-level="+opt]
    lib = work / "libcodec.rlib"
    sp.run(flags+["--crate-name=codec", "--crate-type=rlib", src, "-o", lib], check=True)
    sp.run(flags+[Path(__file__).with_name("probe.rs"), "--extern", f"codec={lib}",
                  "-o", work/"probe"], check=True)
    got = sp.check_output([work/"probe"], input=wire, text=True).splitlines()
    assert got == expected, next((cases[i], a, b) for i, (a,b) in enumerate(zip(got,expected)) if a!=b)
    print("opt", opt, "matched", len(got))
for change in (dict(cutoff=boundary+1),dict(advance=False),dict(scale=9)):
    count = sum(model(b, **change) != exp for b, exp in zip(cases, expected))
    assert count
    print("mutated", list(change), "mismatches", count)
