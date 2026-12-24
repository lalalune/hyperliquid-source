"""Static observations on node #115 0x290e590 (ValidatorL1VoteAction compact JSON writer) and a near-miss comparison."""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x290E590
VGA = (0x28F6CB0, 0x28F3EB0)
SITE = 0x1743
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


class Image:
    def __init__(self, path):
        raw = path.read_bytes()
        self.sha = hashlib.sha256(raw).hexdigest()
        self.e = ELFFile(open(path, "rb"))
        t = self.e.get_section_by_name(".text")
        self.tbase, self.text = t["sh_addr"], t.data()
        h = self.e.get_section_by_name(".eh_frame_hdr")
        hd, self.hbase = h.data(), h["sh_addr"]
        n = struct.unpack_from("<I", hd, 8)[0]
        self.tab = [struct.unpack_from("<ii", hd, 12 + 8 * i) for i in range(n)]
        self.starts = [self.hbase + a for a, _ in self.tab]
        eh = self.e.get_section_by_name(".eh_frame")
        self.ebase, self.ed = eh["sh_addr"], eh.data()

    def fde(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        o = self.hbase + self.tab[i][1] - self.ebase
        return self.starts[i], self.starts[i] + struct.unpack_from("<I", self.ed, o + 12)[0]

    def read(self, va, n):
        for s in self.e.iter_segments():
            if s["p_type"] == "PT_LOAD" and s["p_vaddr"] <= va < s["p_vaddr"] + s["p_filesz"]:
                return s.data()[va - s["p_vaddr"]: va - s["p_vaddr"] + n]
        return b""

    def code(self, a, b):
        return self.text[a - self.tbase: b - self.tbase]

    def insns(self, a, b):
        return list(MD.disasm(self.code(a, b), a))

    def callers(self, target):
        out = []
        for m in re.finditer(rb"[\xe8\xe9]", self.text):
            o = m.start()
            if o + 5 > len(self.text):
                break
            if self.tbase + o + 5 + struct.unpack_from("<i", self.text, o + 1)[0] == target:
                out.append(self.tbase + o)
        return out


def observe(img):
    a, b = img.fde(START)
    ins = img.insns(a, b)
    keys, calls = [], {}
    for i, x in enumerate(ins):
        m = re.match(r"rsi, \[rip ([-+]) 0x([0-9a-f]+)\]$", x.op_str)
        if x.mnemonic == "lea" and m and i + 2 < len(ins):
            va = x.address + x.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            ln = None
            for y in ins[i + 1: i + 3]:
                k = re.match(r"edx, (0x[0-9a-f]+|\d+)$", y.op_str)
                if y.mnemonic == "mov" and k:
                    ln = int(k.group(1), 0)
            if ln:
                keys.append(img.read(va, ln).decode())
        if x.mnemonic == "call" and x.op_str.startswith("0x"):
            t = int(x.op_str, 16)
            fa, fb = img.fde(t)
            calls.setdefault(hex(t), {"count": 0, "fde_size": fb - fa})["count"] += 1
    lone = img.callers(START)
    sites = {}
    for top in VGA:
        x = img.insns(top + SITE, top + SITE + 5)[0]
        sites[hex(top)] = {"site": hex(top + SITE), "insn": x.mnemonic + " " + x.op_str}
    return {
        "node_sha256": img.sha,
        "fde": [hex(a), hex(b), b - a],
        "body_sha256": hashlib.sha256(img.code(a, b)).hexdigest(),
        "keys_in_code_order": keys,
        "callees": dict(sorted(calls.items())),
        "callers": [hex(c) for c in lone],
        "caller_fde": [list(map(hex, img.fde(c))) for c in lone],
        "vote_global_sites": sites,
    }


def norm(insns):
    out = []
    for i in insns:
        op = i.op_str
        if i.mnemonic == "call" or i.mnemonic.startswith("j") or "rip" in op:
            op = "*"
        out.append(i.mnemonic + " " + op)
    return out


def compare(img, binpath, pattern):
    import difflib
    e = ELFFile(open(binpath, "rb"))
    st = e.get_section_by_name(".symtab")
    tx = e.get_section_by_name(".text")
    td, tb = tx.data(), tx["sh_addr"]
    a, b = img.fde(START)
    tgt = norm(img.insns(a, b))
    rows = []
    for s in st.iter_symbols():
        if s["st_info"]["type"] == "STT_FUNC" and re.search(pattern, s.name) and s["st_size"] > 2000:
            o = s["st_value"] - tb
            src = norm(MD.disasm(td[o: o + s["st_size"]], s["st_value"]))
            d = list(difflib.unified_diff(src, tgt, lineterm="", n=0))
            minus = sum(1 for l in d if l.startswith("-") and not l.startswith("---"))
            plus = sum(1 for l in d if l.startswith("+") and not l.startswith("+++"))
            rows.append({"symbol_value": hex(s["st_value"]), "size": s["st_size"], "minus": minus, "plus": plus})
    rows.sort(key=lambda r: r["minus"] + r["plus"])
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--compare", type=Path)
    ap.add_argument("--pattern", default="ValidatorL1VoteAction.*serialize")
    args = ap.parse_args()
    img = Image(NODE)
    if img.sha != SHA:
        sys.exit("wrong node binary")
    if args.compare:
        print(json.dumps(compare(img, args.compare, args.pattern), indent=1))
        return
    obs = observe(img)
    rec = HERE / "records.json"
    if args.write:
        rec.write_text(json.dumps({"target": obs}, indent=1) + "\n")
    if args.self_test:
        want = json.loads(rec.read_text())["target"]
        if want != obs:
            sys.exit("records.json differs from the binary")
        print("self-test ok")
        return
    print(json.dumps(obs, indent=1))


if __name__ == "__main__":
    main()
