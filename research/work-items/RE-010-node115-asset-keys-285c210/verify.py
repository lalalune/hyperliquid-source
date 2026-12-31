#!/usr/bin/env python3
"""RE-010 #3924. SystemSendAsset key selector 0x285c210 (225 B) and twin, rebuilt and placed."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location(
    "dispatch_switches_115", HERE.parent / "RE-010-node115-dispatch-switches/verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

START, SIZE = 0x285c210, 225
TWINS = (0x285c210, 0x58c08c0)
DROP_ERROR = 0x44e0810
SET_FROM_ITER = 0x451e890
SET_EVIDENCE = "research/work-items/RE-010-node115-transfer-handlers/records.json"
BASE = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
        "-Ccodegen-units=16", "-Clto=thin"]
PASSES = ["-Cno-prepopulate-passes", "-Cpasses=function(memcpyopt),default<O3>"]
SYMBOL = re.compile(r"^_ZN\d+\w+?10asset_keys17h[0-9a-f]{16}E$")


def build(extra):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        cmd = ["rustc", "+1.95.0", *BASE, *extra, "--crate-type=bin", "--crate-name=ak",
               "--emit=obj", "--out-dir", temp, "-Csave-temps", "-Awarnings",
               str(HERE / "main.rs")]
        subprocess.run(cmd, check=True, cwd=ROOT)
        found = []
        for path in sorted(Path(temp).glob("*.o")):
            obj = d.Object(path.read_bytes())
            for name, index, value, size in obj.functions:
                text = ".text." + name
                if SYMBOL.match(name) and text in obj.data:
                    body = obj.data[text]
                    require(value == 0 and size == len(body), "function extent")
                    rel = [dict(offset=o, kind=k, symbol=s, addend=a)
                           for o, k, s, a in obj.relocations(text)]
                    found.append((name, body, rel))
        require(len(found) == 1, "one asset_keys body")
        return found[0]


def callee(symbol):
    if "BTreeSet" in symbol and "from_iter" in symbol:
        return SET_FROM_ITER
    require("drop_in_place" in symbol and "Error" in symbol, "unexpected callee " + symbol)
    return DROP_ERROR


def place(body, rel, start=START):
    require([callee(r["symbol"]) for r in rel] == [DROP_ERROR, DROP_ERROR, SET_FROM_ITER], "call order")
    out = bytearray(body)
    for r in rel:
        off = r["offset"]
        require(r["kind"] in (2, 4) and r["addend"] == -4, "PC-relative call")
        require(body[off - 1] == 0xe8 and body[off:off + 4] == bytes(4), "call field")
        out[off:off + 4] = struct.pack("<i", callee(r["symbol"]) + r["addend"] - (start + off))
    return bytes(out)


def norm_diff(a, b):
    import capstone
    import difflib
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def norm(code):
        out = []
        for i in md.disasm(code, 0):
            op = i.op_str
            if i.mnemonic == "call":
                op = "EXT"
            out.append(i.mnemonic + " " + op)
        return out
    x, y = norm(a), norm(b)
    sm = difflib.SequenceMatcher(None, x, y, autojunk=False)
    return dict(insns=[len(x), len(y)], unmatched=sum(max(i2 - i1, j2 - j1)
                for t, i1, i2, j1, j2 in sm.get_opcodes() if t != "equal"))


def target(start=START, image=None):
    image = image or d.read_target(d.NODE.read_bytes())
    require(image.exact_fde(start) == (start, start + SIZE), "native FDE extent")
    pos = image.offset(start)
    return bytes(image.blob[pos:pos + SIZE])


def run():
    image = d.read_target(d.NODE.read_bytes())
    code = target(START, image)
    first = build(PASSES)
    second = build(PASSES)
    require(first[1:] == second[1:], "repeat build differs")
    name, body, rel = first
    placed = place(body, rel)
    twins = []
    for va in TWINS:
        native = target(va, image)
        require(place(body, rel, va) == native, "placed body differs at %#x" % va)
        twins.append(dict(start=hex(va), end=hex(va + SIZE), sha256=d.digest(native), placed_equal=True))
    control_name, control_body, control_rel = build([])
    fields = {r["offset"] + k for r in rel for k in range(4)}
    raw_equal = sum(p == q for p, q in zip(body, code))
    mutations = 0
    for i in range(SIZE):
        for bit in range(8):
            bad = bytearray(placed)
            bad[i] ^= 1 << bit
            require(bytes(bad) != code, "mutation must fail")
            mutations += 1
    return dict(
        target=dict(start=hex(START), end=hex(START + SIZE), size=SIZE, sha256=d.digest(code)),
        twins=twins,
        rebuilt=dict(symbol=name, size=len(body), sha256=d.digest(body), relocations=rel,
                     raw_equal_unplaced=raw_equal, outside_relocation_equal=sum(
                         p == q for i, (p, q) in enumerate(zip(body, code)) if i not in fields),
                     placed_sha256=d.digest(placed), placed_equal=placed == code),
        callees=dict(set_from_iter=hex(SET_FROM_ITER), set_evidence=SET_EVIDENCE, drop_error=hex(DROP_ERROR)),
        control_without_memcpyopt_first=dict(size=len(control_body), sha256=d.digest(control_body),
                                             placed_equal=place(control_body, control_rel) == code,
                                             **norm_diff(code, control_body)),
        flags=dict(base=BASE, passes=PASSES),
        main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
        bit_flips_rejected=mutations,
        rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
    ), placed, body, rel


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    record, placed, body, rel = run()
    twin = place(body, rel, TWINS[1])
    require(record["rebuilt"]["placed_equal"], "placed body differs")
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        (HERE / "rebuilt.hex").write_text(placed.hex() + "\n")
        (HERE / "rebuilt-58c08c0.hex").write_text(twin.hex() + "\n")
    else:
        require((HERE / "records.json").read_text() == text, "records.json is stale")
        require(bytes.fromhex((HERE / "rebuilt.hex").read_text()) == placed, "rebuilt.hex is stale")
        require(bytes.fromhex((HERE / "rebuilt-58c08c0.hex").read_text()) == twin, "twin hex is stale")
    print(json.dumps(dict(placed_equal=True, size=SIZE, raw_equal_unplaced=record["rebuilt"]["raw_equal_unplaced"],
                          control=record["control_without_memcpyopt_first"]), sort_keys=True))


if __name__ == "__main__":
    main()
