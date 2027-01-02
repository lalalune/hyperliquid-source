"""Run from project root. Only independent Rust runs, never the target."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
packet = Path(__file__).parent
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(va, length):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset+length])


def body(start, end, ranges):
    assert image.exact_fde(start) == (start, end)
    data = read(start, end-start)
    print(hex(start), hex(end), len(data), digest(data))
    ins = {}
    for i in cs.disasm(data, start):
        ins[i.address] = i
        if any(a <= i.address < b for a, b in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end
    return ins


def rip(i):
    return i.address + i.size + i.disp


def run(*cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw)


print(SHA256, sys.version.split()[0], capstone.__version__, run("rustc", "-V").strip())
print(run("objdump", "-V").splitlines()[0])
handler = body(0x54e3030, 0x54e3736, [(0x54e3502, 0x54e3517), (0x54e354a, 0x54e3563)])
start, end = 0x421b2e0, 0x421b42b
label = body(start, end, [(start, end)])
book = body(0x3c087b0, 0x3c08902, [(0x3c087c2, 0x3c087e9), (0x3c08818, 0x3c08859),
                                   (0x3c088a4, 0x3c088d6)])
assert digest(read(0x3c087b0, 338)) == "5a27ae0348eef21ec1ddb94b134c663820dee1842445f89a153c95743f187453"
for op in [handler[0x54e3511], label[0x421b33f]] + [i for i in label.values() if i.mnemonic == "call"]:
    slot = rip(op)
    dest = image.relative().get(slot)
    print(hex(op.address), hex(slot), hex(dest) if dest else "external/unresolved")
    expected = {0x54e3511: start, 0x421b300: 0x3c087b0, 0x421b33f: 0x1689420, 0x421b35a: 0x141e3a0}
    if op.address in expected:
        assert dest == expected[op.address]
copy, = (line for line in run("readelf", "-rW", "artifacts/node/115/hl-node").splitlines()
         if line.startswith("00000000064df508 "))
print(copy)
assert "memcpy@GLIBC_2.14" in copy
fmt = body(0x1689420, 0x168952a, [(0x1689429, 0x1689444), (0x168946d, 0x168949c)])
digits = read(rip(fmt[0x1689431]), 200)
assert digits == b"".join(b"%02d" % n for n in range(100))
template = read(rip(label[0x421b34b]), 4)
default = label[0x421b3c9].bytes[-4:].decode()
print("template", template.hex(), "default", default, "decimal pairs", digits.decode())
assert template == b"\x01+\xc0\0" and default == "USDC"
assert label[0x421b30f].mnemonic == "ja" and label[0x421b30b].operands[1].imm == 1
factor = label[0x421b311].operands[1].imm
assert factor == 10 and label[0x421b31b].mnemonic == "jo"
limit = 2**64-1
ids = [0, 1, 9, 10, 99, 100, 999, 1000, 2**53+1, limit//factor, limit//factor+1, limit]
cases = list(itertools.product(range(3), ids, range(6)))
inputs = "".join(f"{k} {n} {m}\n" for k, n, m in cases)


def oracle(key, n, mode, wrap=False, errors=False):
    # Singleton map path: first match wins. Tag 3 also uses fallback.
    if mode in (0, 1, 5) or (errors and mode in (3, 4)):
        value = n * factor + (mode == 1)
        return chr(template[1]) + str(value & limit if wrap else min(value, limit))
    return [default, "HYPE", ""][key]


risk = Path("src/node115-risk-book-lookups")
source = risk / "src/main.rs"
assert digest(source.read_bytes()) == "b3ec727fa1c3a8a940d105b538d0cf89f4f9b9824a34f02d1e40afbd61a1fefc"
previous = None
for trial in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        w = Path(tmp)
        run("cargo", "build", "--offline", "--locked", "--release", "--target-dir", w,
            "--manifest-path", risk/"Cargo.toml", "-q")
        deps = w/"release/deps"
        indexmap, = sorted(deps.glob("libindexmap-*.rlib"))
        flags = ["rustc", "-O", "-C", "overflow-checks=yes", "-L", f"dependency={deps}"]
        run(*flags, "--edition=2021", "--crate-name=book", "--crate-type=rlib",
            "--extern", f"indexmap={indexmap}", source, "-o", w/"libbook.rlib")
        run(*flags, "--edition=2024", "--crate-name=rewards", "--crate-type=rlib",
            "src/node115-claim-rewards/lib.rs", "-o", w/"librewards.rlib")
        run(*flags, "--edition=2021", "--extern", f"book={w}/libbook.rlib",
            "--extern", f"rewards={w}/librewards.rlib", packet/"probe.rs",
            "--emit", f"obj={w}/probe.o,link={w}/probe")
        obj = w/"probe.o"
        run("objcopy", "-O", "binary", "-j", ".text.label", obj, w/"body")
        raw = (w/"body").read_bytes()
        assert raw and (previous is None or previous == raw)
        previous = raw
        print("build", trial+1, len(raw), digest(raw), "target", end-start)
        if not trial:
            print(raw.hex())
            relocs = run("objdump", "-r", "-j", ".text.label", obj).split("RELOCATION RECORDS")[1].strip()
            print(relocs)
            assert "side_of" in relocs and "Display" in relocs and "format_inner" in relocs
            symbol = next(line.split()[2].split("-")[0] for line in relocs.splitlines()
                          if "R_X86_64_PC32" in line and ".Lanon" in line and ".data" not in line)
            row, = (line.split() for line in run("objdump", "-t", obj).splitlines()
                    if line.endswith(" " + symbol))
            offset, section = int(row[0], 16), row[-3]
            run("objcopy", "-O", "binary", "-j", section, obj, w/"strings")
            compiled = (w/"strings").read_bytes()[offset:offset+4]
            assert compiled == template
            print("format relocation", symbol, section, offset, compiled.hex())
        assert template in obj.read_bytes() and default.encode() in raw
        results = run(w/"probe", input=inputs).splitlines()
        assert results == [oracle(*c) for c in cases]
        for option in ("wrap", "errors"):
            diff = sum(result != oracle(*case, **{option: True}) for case, result in zip(cases, results))
            print(option, "differences", diff)
            assert diff
        print("passed", len(results), digest("\n".join(results).encode()))
