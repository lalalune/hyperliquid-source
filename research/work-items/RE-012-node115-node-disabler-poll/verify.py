"""Static checks and model comparison for node #115 poll 0x5a6d200 (node_disabler loop)."""
import difflib
import os
import hashlib
import json
import re
import struct
import subprocess
import sys

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5A6D200, 0x5A6D385
BODY_SHA = None
FACTS = [
    (0x5A6D20F, "0fb6871c010000", "state byte at +0x11c"),
    (0x5A6D240, "4c8dbb80000000", "sleep future at +0x80"),
    (0x5A6D24D, "e8", "direct call to sleep poll"),
    (0x5A6D25A, "80bb1001000003", "sleep future state +0x110 == 3"),
    (0x5A6D2C3, "48c7442418" + "0d000000", "name length 13"),
    (0x5A6D2CC, "48c744240800000000", "name holder word 0 = 0"),
    (0x5A6D2D5, "4881c740010000", "wrapper receiver = owner data + 0x130"),
    (0x5A6D303, "e8", "direct call to wrapper"),
    (0x5A6D308, "48b80000000000002440", "binary64 10.0"),
    (0x5A6D325, "c6831c01000003", "pending state 3"),
    (0x5A6D32C, "b001", "explicit Pending return"),
    (0x5A6D370, "c6831c01000002", "poisoned state 2 on unwind"),
]
CALLS = {0x5A6D24D: 0x5A2F550, 0x5A6D303: 0x4F28340, 0x5A6D236: 0x5A52790, 0x5A6D2A3: 0x5A52490, 0x5A6D36B: 0x5A4BAB0}


def sections(path):
    out = subprocess.run(["objdump", "-h", path], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 6 and p[0].isdigit():
            rows.append((p[1], int(p[3], 16), int(p[2], 16), int(p[5], 16)))
    return rows


def read_va(data, secs, va, n):
    for name, vma, size, off in secs:
        if vma <= va and va + n <= vma + size and name != ".bss":
            return data[off + va - vma: off + va - vma + n]
    raise SystemExit("unmapped va %x" % va)


def target_facts(path, data=None):
    if data is None:
        data = open(path, "rb").read()
    secs = sections(path)
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("not node #115")
    body = read_va(data, secs, START, END - START)
    for va, hx, what in FACTS:
        got = body[va - START: va - START + len(hx) // 2].hex()
        if got != hx:
            raise SystemExit("fact failed: %s at %x: %s" % (what, va, got))
    for site, dest in CALLS.items():
        rel = struct.unpack("<i", body[site - START + 1: site - START + 5])[0]
        if site + 5 + rel != dest:
            raise SystemExit("call %x does not reach %x" % (site, dest))
    name = read_va(data, secs, 0x93B0A9, 13)
    if name != b"node_disabler":
        raise SystemExit("name literal")
    locs = {}
    for loc in (0x64B8AE8, 0x64B8B00):
        ln, line, col = struct.unpack("<QII", read_va(data, secs, loc + 8, 16))
        locs[hex(loc)] = [ln, line, col]
    if locs != {"0x64b8ae8": [16, 964, 46], "0x64b8b00": [16, 966, 30]}:
        raise SystemExit("locations %r" % locs)
    return body, dict(window=[hex(START), hex(END)], bytes=len(body),
                      body_sha256=hashlib.sha256(body).hexdigest(), locations=locs, facts=len(FACTS), calls=len(CALLS))


def request_drop(data, secs):
    here = os.path.dirname(os.path.abspath(__file__))
    rec = json.load(open(os.path.join(here, "records.json")))["records"][0]
    src = bytes.fromhex(open(os.path.join(here, "request-drop.hex")).read().strip())
    tgt = read_va(data, secs, rec["start"], rec["end"] - rec["start"])
    if hashlib.sha256(src).hexdigest() != rec["source_body_sha256"] or hashlib.sha256(tgt).hexdigest() != rec["target_body_sha256"]:
        raise SystemExit("request drop hashes")
    masks = set()
    for r in rec["relocations"]:
        masks |= set(range(r["offset"], r["offset"] + r["width"]))
    diffs = [i for i in range(len(tgt)) if i not in masks and src[i] != tgt[i]]
    if len(src) != len(tgt) or diffs:
        raise SystemExit("request drop differs at %r" % diffs[:8])
    sym2dst, dst2sym = {}, {}
    for b in rec["bindings"]:
        rel = struct.unpack("<i", tgt[b["offset"]:b["offset"] + 4])[0]
        dest = rec["start"] + b["offset"] + 4 + rel
        if hex(dest) != b["target"]:
            raise SystemExit("binding target %x" % dest)
        if sym2dst.setdefault(b["model_symbol"], dest) != dest or dst2sym.setdefault(dest, b["model_symbol"]) != b["model_symbol"]:
            raise SystemExit("inconsistent binding")
    return dict(bytes=len(tgt), relocation_fields=len(masks) // 4, symbols=len(sym2dst), non_relocation_differences=0)


def norm(lines):
    res = []
    for l in lines:
        m = re.match(r"\s*[0-9a-f]+:\t(.*)", l)
        if not m:
            continue
        s = re.sub(r"[0-9a-f]+ <[^>]*>", "T", m.group(1))
        s = re.sub(r"#.*", "", s)
        s = re.sub(r"rip\+0x[0-9a-f]+\]", "rip+X]", s).rstrip()
        res.append(s)
    return res


def model_diff(path, obj):
    t = subprocess.run(["objdump", "-d", "-Mintel", "--no-show-raw-insn", "--start-address=%#x" % START,
                        "--stop-address=%#x" % END, path], capture_output=True, text=True, check=True).stdout
    m = subprocess.run(["objdump", "-d", "-C", "-Mintel", "--no-show-raw-insn", obj],
                       capture_output=True, text=True, check=True).stdout
    sym = "<nrdis::lib::node_disabler::" + chr(123) + "closure#0" + chr(125) + ">:"
    block = m[m.index(sym):].split("\n\n")[0].splitlines()[1:]
    tl, ml = norm(t.splitlines()), norm(block)
    sm = difflib.SequenceMatcher(a=ml, b=tl, autojunk=False)
    hunks = [[op, ml[i1:i2], tl[j1:j2]] for op, i1, i2, j1, j2 in sm.get_opcodes() if op != "equal"]
    same = sum(i2 - i1 for op, i1, i2, j1, j2 in sm.get_opcodes() if op == "equal")
    return dict(model_insns=len(ml), target_insns=len(tl), equal_insns=same, hunks=hunks, matched=not hunks)


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    body, row = target_facts(path, data)
    row["request_drop"] = request_drop(data, sections(path))
    if "--self-test" in sys.argv:
        fails = 0
        for va, hx, what in FACTS[:4]:
            bad = bytearray(data)
            off = [o for n, v, s, o in sections(path) if n == ".text"][0]
            vma = [v for n, v, s, o in sections(path) if n == ".text"][0]
            bad[off + va - vma] ^= 0xFF
            try:
                global SHA
                saved, SHA = SHA, hashlib.sha256(bad).hexdigest()
                target_facts(path, bytes(bad))
            except SystemExit:
                fails += 1
            finally:
                SHA = saved
        print("self-test: %d/4 controls fail closed" % fails)
        if fails != 4:
            sys.exit(1)
    if "--model" in sys.argv:
        row["model"] = model_diff(path, sys.argv[sys.argv.index("--model") + 1])
    print(json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    main()
