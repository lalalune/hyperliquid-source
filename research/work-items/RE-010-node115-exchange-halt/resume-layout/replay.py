"""Build only repository Rust. Bind observed external addresses, never target code."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
base = Path("research/work-items/RE-001-i3920-hip3-check-and-subdeployers")
sys.path.insert(0, str(base.resolve()))
from rebuild import extract_compiled_functions

sha = lambda b: hashlib.sha256(b).hexdigest()
fragment = Path("src/node115-hip3-disabled-record/comparison/resume.rs")
target = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3920 node115", sha(target), "fragment", sha(fragment.read_bytes()))
flags = "rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1".split()
print(subprocess.check_output(flags[:2]+["-V"], text=True).strip(), *flags[2:])
rows = json.loads((base/"records.json").read_bytes())["records"][:3]


def build(folder, revised, test):
    ext = (base/"ext.rs").read_text(encoding="utf-8")
    src = (base/"hip3_check.rs").read_text(encoding="utf-8")
    if revised:
        ext = ext.replace("[u64; 2]", "std::collections::BTreeSet<usize>").replace("0x4d8", "0x4e0")
        start = src.index("#[inline(never)]\npub fn check_4c8")
        end = src.index("#[repr(u16)]", start)
        src = src[:start]+fragment.read_text(encoding="utf-8")+"\n"+src[end:]
    (folder/"ext.rs").write_text(ext, encoding="utf-8")
    (folder/"hip3_check.rs").write_text(src, encoding="utf-8")

    def run(*args):
        return subprocess.check_output(args, cwd=folder, text=True)

    run(*flags, "--crate-type=rlib", "ext.rs")
    cmd = flags+["--extern", "ext=libext.rlib", "hip3_check.rs"]
    run(*cmd, "--crate-type=bin", "--emit=obj")
    if test:
        run(*cmd, "--test", "-o", "owned")
        print(run("./owned", "--test-threads=1").split("finished in")[0].strip())
    obj = (folder/"hip3_check.o").read_bytes()
    output = run("objdump", "-r", "hip3_check.o")
    functions = extract_compiled_functions(obj)
    for row in rows[:2]:
        block = output.split("RELOCATION RECORDS FOR [.text."+row["compiled_symbol"]+"]:")[1].split("\n\n")[0]
        if test:
            print(row["compiled_symbol"] + block)
        assert block.count("LAZY_308") == 3 and block.count("check_4c8") == 1
    print("set helper extent", next(len(b) for k,(b,_) in functions.items() if "check_4c8" in k))
    return [functions[r["compiled_symbol"]] for r in rows]


def place(a, raw, rel):
    # Observed bindings from resume-links. A symbol has a single base even
    # when the code references both the cell and its interior state word.
    lazy = 0x64f01c0
    symbols = [0x44e0810, 0x243fb20 if a == 0x2bee530 else 0x51d6a30,
               lazy, lazy, lazy, 0x63fe250, 0x63fe278, 0x64df9f0, 0x7d3212,
               0x648c5f8, 0x648b9a8, 0x64df6a0, 0x44e0810, 0x63f0a50, 0x64df4c0]
    placed = bytearray(raw)
    for r, sym in zip(rel, symbols, strict=True):
        off = r["offset"]
        assert r["type"] in (2, 4, 9) and r["width"] == 4
        struct.pack_into("<i", placed, off, sym+r["addend"]-(a+off))
    return bytes(placed)


with tempfile.TemporaryDirectory(dir="work") as tmp:
    folder = Path(tmp)
    old = build(folder, False, False)
    new = build(folder, True, True)
    assert new == build(folder, True, False)
for row, (before, prev), (raw, rel) in zip(rows, old, new, strict=True):
    a = row["start"]
    assert sha(before) == row["source_body_sha256"] and prev == row["relocations"]
    assert raw == before and len(raw) == 308
    assert rel == [dict(r, addend=20) if r["offset"] in (144, 199) else r for r in prev]
    want = target[a-4096:a-4096+308]
    assert sha(want) == row["target_body_sha256"]
    original = place(a, before, prev)
    revised = place(a, raw, rel)
    diff = [i for i in range(308) if original[i] != want[i]]
    assert diff == [144, 199] and revised == want
    for i in range(15):
        bad = [dict(r) for r in rel]
        bad[i]["addend"] += 1
        assert place(a, raw, bad) != want
    print(hex(a), "raw", sha(raw), "equal positions", sum(x == y for x,y in zip(raw,want)))
    print("before mismatch offsets", diff, "after 308/308", sha(revised), "15 controls rejected")
    print("unplaced", raw.hex())
    print("placed", revised.hex())
