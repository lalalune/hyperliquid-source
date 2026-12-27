# SPDX-License-Identifier: MIT
"""Compile the same Rust order and return types at both visibility boundaries."""
from pathlib import Path
import hashlib
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TWIN = HERE.parent / "RE-006-node115-orderbook-placed-insert-5187640"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u

WRAPPER = r"_ZN9placedins7wrapper17h[0-9a-f]{16}E"
INNER = r"_ZN9placedins5inner17h[0-9a-f]{16}E"
DROP = r"_ZN4core3ptr38drop_in_place\$LT\$placedins\.\.Placed\$GT\$17h[0-9a-f]{16}E"
ERROR = r"_RNvNtCs[0-9A-Za-z]+_5alloc7raw_vec12handle_error"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def role(symbol):
    for pattern, name in ((INNER, "insert"), (DROP, "release"), (ERROR, "allocation error")):
        if re.fullmatch(pattern, symbol):
            return name
    need(symbol in ("_rjem_malloc", "_rjem_sdallocx", "memcpy", "_Unwind_Resume"), "unknown symbol")
    return symbol


def source(internal, narrow):
    text = (TWIN / "harness/main.rs").read_text()
    if narrow:
        need(text.count("o: Option<u64>") == 1, "optional argument")
        text = text.replace("o: Option<u64>", "o: Option<u32>")
    if internal:
        export = "#[unsafe(no_mangle)]\npub fn wrapper"
        need(text.count(export) == 1 and text.count("fn main()") == 1, "peer source")
        text = text.replace(export, "fn wrapper")
        text = text.split("fn main()")[0] + (HERE / "caller.rs").read_text()
    return text


def compile_objects(internal, units, narrow):
    (ROOT / "work").mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="placed-", dir=ROOT / "work"))
    (out / "main.rs").write_text(source(internal, narrow))
    subprocess.run([
        "rustc", "+1.95.0", "--edition", "2024", "--target", "x86_64-unknown-linux-gnu",
        "--crate-name", "placedins", "--crate-type=bin", "-Copt-level=3", "-Clto=thin",
        "-Coverflow-checks=yes", f"-Ccodegen-units={units}", "-Crelocation-model=pic",
        "-Csave-temps", "-Clinker=true", "main.rs", "-o", "placedins",
    ], cwd=out, check=True)
    return [u.Object(path.read_bytes()) for path in sorted(out.glob("placedins.placedins.*.rcgu.o"))]


def find(objects, pattern):
    hit, = [(obj, name, sh, pos, size) for obj in objects
            for names, sh, pos, size in obj.functions() for name in names if re.fullmatch(pattern, name)]
    return hit


def extract(hit):
    obj, name, sh, pos, size = hit
    data, spans = obj.body(sh, pos, size)
    fields = []
    for k, (kind, sym, add) in sorted(obj.relocations(sh).items()):
        if not pos <= k < pos+size:
            continue
        need(k + 4 <= pos + size, "relocation field crosses the function end")
        need(kind in (4, 9), "relocation kind is not a 4-byte PC-relative field")
        need(add == -4, "relocation addend is not -4")
        need(not fields or fields[-1]["offset"] + 4 <= k - pos,
             "relocation fields overlap")
        fields.append(dict(offset=k-pos, width=4, kind=kind, addend=add,
                           symbol=obj.symbol(sym)))
    need(tuple((r["offset"], 4) for r in fields) == spans, "compiler spans")
    frame = obj.frame(sh, pos)
    need(frame["range"] == size, "compiler extent")
    rec = {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in u.FIELDS}
    return data, dict(symbol=name, length=size, fields=fields, unwind=rec, sha256=sha(data))


def build():
    code, records = b"", {}
    for internal, units in [(True, 2), (False, 16)]:
        objects = compile_objects(internal, units, internal)
        wrapper = find(objects, WRAPPER if internal else "wrapper")
        drop = find(objects, DROP)
        insert = find(objects, INNER)
        if internal:
            invoker, _, section, _, _ = find(objects, "invoke")
            edges = [invoker.symbol(sym) for _, sym, _ in invoker.relocations(section).values()]
            need(edges.count(wrapper[1]) == 1, "driver does not call the private wrapper")
        label = "private" if internal else "public"
        for key, hit in ((label, wrapper), (label + "_drop", drop)):
            body, row = extract(hit)
            if hit == wrapper:
                calls = [r["symbol"] for r in row["fields"]]
                need(calls.count(insert[1]) == 1 and calls.count(drop[1]) == 2, "wrong callees")
            records[key] = dict(row, offset=len(code))
            code += body
    return code, records
