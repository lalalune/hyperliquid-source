"""RE-010 #3924. Probe the stream router caller FDE 0x27048a0..0x2704e4f.

Default: check the committed rebuilt.hex and probe.json against node #115.
--rebuild: compile the committed sources and every variant in variants.json
with rustc 1.95.0, then rewrite probe.json and rebuilt.hex.
"""
import argparse
import difflib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "wrapped", HERE.parent / "RE-010-node115-wrapped-action-caller/verify.py")
wrapped = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapped)
d = wrapped.d
require = d.require
START, END = 0x27048a0, 0x2704e4f
SYMBOL = "_ZN103_"
LOW = re.compile(r"test (r\d+b|[a-d]l|[sd]il|[sb]pl), 1$")
SOURCES = ["main.rs", "types.rs", "user.rs", "other.rs"]
REG = re.compile(r"\b(r[a-z0-9]+|e[a-z]{2}|[a-d][lh]|[sd]il|[sb]pl|xmm\d+)\b")


def target_body():
    node = d.read_target(d.NODE.read_bytes())
    require(node.exact_fde(START) == (START, END), "FDE")
    offset = node.offset(START)
    return node.blob[offset:offset + END - START]


def listing(body, base):
    """Instructions with call targets, in-body branch targets and RIP displacements normalized."""
    md = d.capstone.Cs(d.capstone.CS_ARCH_X86, d.capstone.CS_MODE_64)
    out = []
    for ins in md.disasm(body, base):
        op = ins.op_str
        if ins.mnemonic == "call" and op.startswith("0x"):
            op = "EXT"
        elif ins.mnemonic.startswith("j") and op.startswith("0x"):
            dest = int(op, 16)
            op = f"L{dest - base:x}" if base <= dest < base + len(body) else "EXT"
        op = re.sub(r"rip \+ 0x[0-9a-f]+", "rip+X", op).replace("[rip]", "[rip+X]")
        out.append(f"{ins.mnemonic} {op}")
    require(sum(len(i.bytes) for i in md.disasm(body, base)) == len(body), "decode")
    return out


def unmatched(a, b):
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal")


def metrics(body, target):
    a, b = listing(target, START), listing(body, 0)
    mask = lambda xs: [REG.sub("R", x) for x in xs]
    frame = lambda xs: next(x for x in xs if x.startswith("sub rsp, ")).split(", ")[1]
    return dict(bytes=len(body), target_bytes=len(target), instructions=len(b), target_instructions=len(a),
                unmatched=unmatched(a, b), unmatched_registers_masked=unmatched(mask(a), mask(b)),
                frame=frame(b), target_frame=frame(a), source_body_sha256=d.digest(body),
                low_bit_tests=sum(bool(LOW.match(x)) for x in b), target_low_bit_tests=sum(bool(LOW.match(x)) for x in a))


def build(src, target_dir):
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "probe"],
                   cwd=wrapped.HARNESS, check=True, stderr=subprocess.DEVNULL,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_BUILD_JOBS="2"))
    deps = target_dir / "release/deps"
    args = ["rustc", "+1.95.0", *wrapped.FLAGS, "-Awarnings", "-L", f"dependency={deps}"]
    for name in wrapped.CRATES:
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir=target_dir) as tmp:
        for name in SOURCES:
            shutil.copy(src / name, Path(tmp) / name)
        run = subprocess.run([*args, "main.rs"], cwd=tmp, capture_output=True, text=True)
        if run.returncode:
            first = next(l for l in run.stderr.splitlines() if l.startswith("error"))
            return None, first
        objects = [d.Object(p.read_bytes()) for p in Path(tmp).glob("probe.probe.*.rcgu.o")]
        (obj, func), = [(o, f) for o in objects for f in o.functions if f[0].startswith(SYMBOL)]
        body = obj.data[".text." + func[0]]
        require(func[2] == 0 and func[3] == len(body), "FUNC")
        return body, [dict(offset=p, kind=k, symbol=s) for p, k, s, _ in obj.relocations(".text." + func[0])]


def apply(src, edits):
    for name, old, new in edits:
        path = src / name
        text = path.read_text(encoding="utf-8")
        require(old in text, f"edit anchor in {name}")
        path.write_text(text.replace(old, new), encoding="utf-8")


def rebuild():
    target = target_body()
    work = d.ROOT / "work" / HERE.name
    work.mkdir(parents=True, exist_ok=True)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
    body, relocs = build(HERE, work)
    again, _ = build(HERE, work)
    require(body is not None and body == again, "repeat build")
    print("rustc +1.95.0", *wrapped.FLAGS, "main.rs; two builds agree")
    rows = []
    for v in json.loads((HERE / "variants.json").read_text(encoding="utf-8")):
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            for name in SOURCES:
                shutil.copy(HERE / name, Path(tmp) / name)
            apply(Path(tmp), v["edits"])
            vbody, info = build(Path(tmp), work)
        row = dict(name=v["name"])
        row.update(metrics(vbody, target) if vbody else dict(compile_error=info))
        print("variant", json.dumps(row, sort_keys=True))
        rows.append(row)
    return body, relocs, rows


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args(argv)
    target = target_body()
    out, code = HERE / "probe.json", HERE / "rebuilt.hex"
    if args.rebuild:
        body, relocs, rows = rebuild()
    else:
        old = json.loads(out.read_text(encoding="utf-8"))
        body = bytes.fromhex(code.read_text(encoding="utf-8"))
        relocs, rows = old["relocations"], old["variants"]
    base = metrics(body, target)
    packet = dict(target_sha256=d.SHA, start=hex(START), end=hex(END),
                  target_body_sha256=d.digest(target), flags=wrapped.FLAGS,
                  compiler="rustc 1.95.0 LLVM 22.1.2", capstone=d.capstone.__version__,
                  sources={n: d.digest((HERE / n).read_bytes()) for n in SOURCES + ["variants.json"]},
                  probe=base, relocations=relocs, variants=rows)
    data = json.dumps(packet, indent=2) + "\n"
    hexed = "\n".join(body[i:i + 64].hex() for i in range(0, len(body), 64)) + "\n"
    if args.rebuild:
        out.write_text(data, encoding="utf-8")
        code.write_text(hexed, encoding="utf-8")
    require(out.read_text(encoding="utf-8") == data and code.read_text(encoding="utf-8") == hexed, "committed probe results")
    print("node115", d.SHA, f"{START:#x}..{END:#x}")
    print("probe", json.dumps(base, sort_keys=True))
    print(f"{len(rows)} variants recorded; not a byte match")


if __name__ == "__main__":
    main()
