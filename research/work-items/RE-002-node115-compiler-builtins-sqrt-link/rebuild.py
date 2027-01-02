"""Bind the RocksDB sqrt shim using Rust source and the installed sysroot independently."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.with_name("RE-002-node115-compiler-builtins-arithmetic-link")
base = runpy.run_path(str(PRIOR / "verify.py"))
need, sha = base["need"], base["sha"]


def definitions(lib):
    return subprocess.check_output(["nm", "-A", "--defined-only", "--no-demangle", lib],
                                   text=True, stderr=subprocess.DEVNULL).splitlines()


def member_object(lib, member):
    return base["Object"](subprocess.check_output(["ar", "p", lib, member]))


def sqrt_section(lib, table):
    line, = [line for line in table if line.endswith(" W sqrt")]
    member = line.split(":")[1]
    obj = member_object(lib, member)
    syms = obj.symbols(obj.names.index(".symtab"))
    func, = [s for s in syms if s["name"] == "sqrt" and s["info"] & 15 == 2]
    raw = obj.contents(func["section"])
    need(func["size"] == len(raw) == 5 and func["value"] == 0, "whole sqrt")
    need(not list(base["relocations"](obj, syms, func)), "unexpected sqrt relocation")
    return member, obj, raw


def rebuild(archive, tmp):
    data = (HERE.parents[2] / "artifacts/node/115/hl-node").read_bytes()
    need(sha(data) == base["TARGET_SHA"], "node 115")
    target = base["Image"](data)
    previous = json.loads((PRIOR / "comparison.json").read_bytes())
    fma = json.loads((base["FMA"] / "cohort.json").read_bytes())["entries"]
    fallback = json.loads((base["FMA"] / "fallback.json").read_bytes())
    base["compile_object"](archive, tmp)
    lib = tmp / "libbuiltins.rlib"
    table = definitions(lib)
    member, obj, raw = sqrt_section(lib, table)
    sysroot = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    stock, = sorted(sysroot.glob("libcompiler_builtins-*.rlib"))
    expected, = [s for s in json.loads((HERE.with_name("RE-002-node115-std-census") / "census.json").read_bytes())
                 ["inputs"] if s["file"] == stock.name]
    need(sha(stock.read_bytes()) == expected["sha256"], "published library")
    stock_member, _, stock_raw = sqrt_section(stock, definitions(stock))
    need(raw == stock_raw, "published and fresh sqrt")
    va, = [a for a, b in target.fdes if b - a == len(raw) and target.read(a, len(raw)) == raw]
    candidates = [(va, "sqrt", member, obj, None)]
    for r in previous["rows"]:
        symbol = r["symbol"]
        unit, = [l.split(":")[1] for l in table if l.split() and l.split()[-1] == symbol
                 and l.split()[-2] in ("T", "t", "W")]
        prior = next((e for e in fma if e["start"] == r["start"]), None)
        candidates.append((int(r["start"], 16), symbol, unit, member_object(lib, unit), prior))
    code, functions, intervals = bytearray(), [], []
    for at, name, unit, source, prior in candidates:
        row, linked = base["measure"](source, name, at, target, prior, fallback)
        align = row["source_section_alignment"]
        need(align == 16, "alignment")
        code.extend(b"\xcc" * (-(va + len(code)) % align))
        need(va + len(code) == at, "predicted section coordinate")
        intervals.append((at, at+len(linked)))
        functions.append(dict(symbol=name, member=unit, offset=len(code), bytes=len(linked), sha256=sha(linked)))
        code.extend(linked)
    need([f for f in target.fdes if f[0] < va+len(code) and f[1] > va] == intervals, "every FDE")
    need(code == target.read(va, len(code)), "complete span")
    # A scalar single-precision square root differs in the mandatory SSE prefix.
    need(raw[0] == 0xf2 and bytes([0xf3]) + raw[1:] != target.read(va, 5), "single precision")
    need(target.read(va-16, 5) != raw and target.read(va+16, 5) != raw, "neighbor control")
    no_fill = b"".join(code[r["offset"]:r["offset"]+r["bytes"]] for r in functions)
    need(no_fill != target.read(va, len(no_fill)), "missing fill control")
    record = dict(id="node115-compiler-builtins-sqrt", symbol="Rust 1.95.0 compiler_builtins sqrt",
                  start=va, length=len(raw), offset=0, sha256=sha(raw))
    report = dict(target_sha256=sha(data), rust_src_sha256=base["RUST_SRC"], sysroot=expected,
                  sysroot_member=stock_member, function_bytes=len(no_fill), span_bytes=len(code),
                  fill_bytes=len(code)-len(no_fill), span_sha256=sha(code), functions=functions, records=[record])
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args.archive.resolve(), Path(tmp))
    for name, raw in outputs.items():
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output / name).write_bytes(raw)
        else:
            need(raw == (HERE / name).read_bytes(), name)
        print(sha(raw), name)
