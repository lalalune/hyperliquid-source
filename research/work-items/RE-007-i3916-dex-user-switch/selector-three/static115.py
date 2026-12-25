"""Static projection shared by selector replays. No node execution."""
import contextlib
import io
import runpy
import subprocess
from hashlib import sha256
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
tables = Path(__file__).resolve().parents[1] / "handler-tables"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    env = runpy.run_path(str(tables / "compare.py"))
assert log.getvalue() == (tables / "offline.log").read_text()
print("RE-010 #3920", env["digest"], "handler-tables exact")
read, md, fdes, dyn, bases = (env[k] for k in ("read", "md", "fdes", "dyn", "bases"))
assert dyn[0x64e5b38] == (8, 0x46aac00)
assert dyn[0x64df4a0] == (8, 0x635de30)


def decode(base, size, ranges):
    assert fdes[base] == base + size
    body = read(".text", base, size)
    print(hex(base), size, sha256(body).hexdigest())
    code = {i.address-base: i for i in md.disasm(body, base)}
    assert sum(i.size for i in code.values()) == size
    for start, end in ranges:
        assert start in code and (end == size or end in code)
        for k, i in code.items():
            if start <= k < end:
                print(hex(i.address), hex(k), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return code


def imm(i):
    return i.operands[-1].imm


def slot(i):
    return i.address+i.size+i.disp


def check(code, validate, changes):
    validate(code)
    for off, byte in changes:
        ins = code[off]
        raw = bytearray(ins.bytes)
        raw[byte] ^= 1
        altered = next(md.disasm(bytes(raw), ins.address))
        try:
            validate({**code, off: altered})
        except AssertionError:
            print("rejected", hex(ins.address), raw.hex())
        else:
            raise ValueError(hex(ins.address))


def quotient(code, mul, shift):
    scale = 1 << (64+imm(code[shift]))
    multiplier = imm(code[mul])
    # Worst rounding error plus largest fractional part is below one.
    error = multiplier*10000-scale
    assert 0 <= error and error*((1 << 64)-1) < scale
    return lambda x: x*multiplier//scale


def compare(name, driver, cases):
    out = Path("work/i3920") / name
    out.parent.mkdir(exist_ok=True, parents=True)
    source = Path("src/node115-dex-registry-user-switch/tests") / (name+".rs")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
    for k in (1, 2):
        exe = str(out)+str(k)
        subprocess.run(flags+["-", "-o", exe], input=source.read_text()+driver,
                       text=True, check=True)
        digest = sha256(Path(exe).read_bytes()).hexdigest()
        print("build", k, digest)
        if k == 1:
            first = digest
        assert digest == first
    result = subprocess.check_output([exe], text=True,
        input="".join(" ".join(map(str, args))+"\n" for args in cases)).splitlines()
    for (args, expected), actual in zip(cases.items(), result, strict=True):
        print(*args, "=>", actual)
        assert actual == expected, (args, expected, actual)
    print("matched", len(result))
