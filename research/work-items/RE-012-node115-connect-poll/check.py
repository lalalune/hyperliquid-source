"""Compare the rebuilt TcpClient connect poll with node #115 0x5ab2680.

Usage: python3 -B check.py TARGET_DIR [--write]
TARGET_DIR is the CARGO_TARGET_DIR of a release build of this crate.
Without --write, records.json and rebuilt.hex must equal the regenerated data.
"""
import difflib, hashlib, json, re, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x5ab2680, 2009
PRIOR = ("research/work-items/RE-012-node115-client-deadlines/rebuilt.hex", 2916, 1602,
         "fc2cd351fe132fe13901275df772f7c009aa627e5df05fdd2df3f2cdb89ffd91")


def sections(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    ent, num, _ = struct.unpack_from("<HHH", data, 0x3a)
    return [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * ent) for i in range(num)]


def read_va(data, va, size):
    for s in sections(data):
        if s[1] == 1 and s[3] <= va and va + size <= s[3] + s[5]:
            return data[s[4] + va - s[3]: s[4] + va - s[3] + size]
    raise ValueError(hex(va))


def symbol(binary, fragment):
    out = subprocess.run(["nm", "-S", str(binary)], capture_output=True, text=True, check=True).stdout
    rows = [l.split() for l in out.splitlines() if fragment in l and "drop_in_place" not in l]
    rows = [r for r in rows if len(r) == 4 and r[2] in "tT"]
    if len(rows) != 1:
        raise ValueError(f"{fragment}: {len(rows)} symbols")
    return int(rows[0][0], 16), int(rows[0][1], 16)


NORM = [(re.compile(r"\[rip\+0x[0-9a-f]+\]"), "[rip+X]"), (re.compile(r"^(call|jmp|j[a-z]+) +(0x)?[0-9a-f]+$"), r"\1 L")]


def disasm(code):
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(code)
        f.flush()
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-Mintel",
                              "--no-show-raw-insn", f.name], capture_output=True, text=True, check=True).stdout
    lines = []
    for l in out.splitlines():
        m = re.match(r"^ *[0-9a-f]+:\t(.*)$", l)
        if not m:
            continue
        t = re.sub(r" *<[^>]*>", "", m.group(1))
        t = re.sub(r" *\x23.*", "", t).rstrip()
        for p, r in NORM:
            t = p.sub(r, t)
        lines.append(re.sub(r"\s+", " ", t))
    return lines


def compare(native, code):
    a, b = disasm(native), disasm(code)
    diff = [l for l in difflib.unified_diff(a, b, lineterm="", n=0) if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    frame = lambda xs: next(x for x in xs if x.startswith("sub rsp,"))
    calls = lambda xs: [x for x in xs if x.startswith("call")]
    return {
        "bytes": len(code),
        "sha256": hashlib.sha256(code).hexdigest(),
        "instructions": len(b),
        "differing_normalized_lines": len(diff),
        "equal_normalized_lines": sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks()),
        "frame": frame(b),
        "calls": len(calls(b)),
        "call_shape_equal": calls(a) == calls(b),
        "raw_equal_prefix": next((i for i, (x, y) in enumerate(zip(native, code)) if x != y), min(len(native), len(code))),
    }


def run(target):
    data = NODE.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("node #115 digest")
    native = read_va(data, START, SIZE)
    binary = Path(target) / "release/connect-poll"
    va, size = symbol(binary, "Client7connect")
    code = read_va(binary.read_bytes(), va, size)
    prior = bytes.fromhex("".join((ROOT / PRIOR[0]).read_text(encoding="utf-8").split()))[PRIOR[1]: PRIOR[1] + PRIOR[2]]
    if hashlib.sha256(prior).hexdigest() != PRIOR[3]:
        raise ValueError("prior registered extent digest")
    na = disasm(native)
    report = {
        "target_sha256": SHA256,
        "native": {"start": START, "end": START + SIZE, "sha256": hashlib.sha256(native).hexdigest(),
                   "instructions": len(na), "frame": next(x for x in na if x.startswith("sub rsp,")),
                   "calls": len([x for x in na if x.startswith("call")])},
        "rebuilt": compare(native, code),
        "prior_registered": dict(compare(native, prior), source=PRIOR[0], offset=PRIOR[1]),
        "byte_credit": False,
    }
    return report, code.hex() + "\n"


if __name__ == "__main__":
    report, raw = run(sys.argv[1])
    out = [("records.json", json.dumps(report, indent=2) + "\n"), ("rebuilt.hex", raw)]
    for name, text in out:
        if "--write" in sys.argv:
            (HERE / name).write_text(text, encoding="utf-8")
        elif (HERE / name).read_text(encoding="utf-8") != text:
            raise SystemExit(name + " differs")
    print(json.dumps({k: report[k] for k in ("native", "rebuilt", "prior_registered")}, indent=1))
