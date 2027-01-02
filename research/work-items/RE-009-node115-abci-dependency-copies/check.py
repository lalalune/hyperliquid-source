"""Check that abci windows which are byte copies of dependency-tagged windows carry the same dependency tag.

Each pair (copy, source) is compared by disassembly of node #115. RIP-relative operands are resolved to
absolute targets. A difference is accepted only when both targets are themselves a listed pair, the
copy calls itself where the source calls itself, or both point at equal .data.rel.ro bytes.
"""
import argparse
import glob
import json
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



ROOT = Path(__file__).resolve().parents[3]
BINARY = ROOT / "artifacts/node/115/hl-node"

PAIRS = [
    (0x24A7460, 0x1608320, 19),
    (0x5615AF0, 0x1608320, 19),
    (0x2930210, 0x1892EE0, 202),
    (0x2930B30, 0x1892EE0, 202),
    (0x3D95590, 0x23128D0, 316),
    (0x41C70D0, 0x23128D0, 316),
    (0x5B16EF0, 0x562C460, 261),
    (0x41D4490, 0x23378B0, 348),
]
CALLEES_CHECKED = [(0x41C6FF0, 0x2308F50, 209)]
CALLEE_PAIRS = {(c, s) for c, s, _ in PAIRS} | {(0x41C6FF0, 0x2308F50), (0x3D95590, 0x23128D0)}


class Image:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.elf = ELFFile(self.f)
        self.text = self.elf.get_section_by_name(".text")
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)

    def read(self, addr, n):
        for s in self.elf.iter_sections():
            if s["sh_type"] != "SHT_NOBITS" and s["sh_addr"] <= addr < s["sh_addr"] + s["sh_size"]:
                self.f.seek(s["sh_offset"] + addr - s["sh_addr"])
                return s.name, self.f.read(n)
        return None, b""

    def insns(self, start, n):
        _, body = self.read(start, n)
        out = []
        for i in self.md.disasm(body, start):
            ops = i.op_str
            target = None
            m = re.search(r"rip \+ (0x[0-9a-f]+)", ops)
            if m:
                target = i.address + i.size + int(m.group(1), 16)
                ops = ops.replace("rip + " + m.group(1), "T")
            elif i.mnemonic == "call" or i.mnemonic.startswith("j"):
                try:
                    target = int(ops, 16)
                    ops = "T"
                except ValueError:
                    pass
            if target is not None and start < target < start + n:
                ops, target = ops + "+" + hex(target - start), None
            out.append((i.mnemonic, ops, target))
        return out


def compare(img, copy, source, n):
    a, b = img.insns(copy, n), img.insns(source, n)
    if len(a) != len(b) or sum(i.size for i in img.md.disasm(img.read(copy, n)[1], copy)) != n:
        return ["instruction count or extent differs"]
    notes = []
    for (ma, oa, ta), (mb, ob, tb) in zip(a, b):
        if (ma, oa) != (mb, ob):
            return ["instruction differs: %s %s / %s %s" % (ma, oa, mb, ob)]
        if ta == tb:
            continue
        if tb == source and (ta, source) in CALLEE_PAIRS:
            notes.append("%s %#x ~ %#x (recursive call to a listed copy of the source)" % (ma, ta, tb))
            continue
        if (ta, tb) in CALLEE_PAIRS:
            notes.append("%s %#x ~ %#x (listed copy pair)" % (ma, ta, tb))
            continue
        sa, da = img.read(ta, 24)
        sb, db = img.read(tb, 24)
        if sa == sb == ".data.rel.ro" and da == db:
            notes.append("%s %#x ~ %#x (equal .data.rel.ro bytes %s)" % (ma, ta, tb, da.hex()))
            continue
        return ["target differs: %s %#x / %#x" % (ma, ta, tb)]
    return notes


def registry():
    out = {}
    for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        d = json.load(open(p), object_pairs_hook=_strict_object_pairs_265_0004)
        for w in d.get("windows", []) if isinstance(d, dict) else d:
            if w.get("target") == "node115":
                out[w["start"]] = (Path(p).name, w)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-registry", action="store_true")
    args = ap.parse_args()
    img = Image(BINARY)
    reg = registry()
    bad = 0
    for copy, source, n in PAIRS:
        notes = compare(img, copy, source, n)
        ok = all("differs" not in x for x in notes)
        line = "%#x copy of %#x, %d B: %s" % (copy, source, n, "equivalent" if ok else "NOT equivalent")
        if not args.skip_registry:
            cf, cw = reg[copy]
            sf, sw = reg[source]
            want = sw.get("dependency")
            have = cw.get("dependency")
            line += "; source %s %s dependency=%s; copy %s %s dependency=%s" % (
                sf, sw.get("component"), want, cf, cw.get("component"), have)
            if cw["end"] - cw["start"] != n or sw["end"] - sw["start"] != n or not want or have != want:
                ok = False
                line += " MISMATCH"
        print(line)
        for x in notes:
            print("    " + x)
        bad += not ok
    for copy, source, n in CALLEES_CHECKED:
        notes = compare(img, copy, source, n)
        ok = all("differs" not in x for x in notes)
        print("callee %#x copy of %#x, %d B: %s" % (copy, source, n, "equivalent" if ok else "NOT equivalent"))
        for x in notes:
            print("    " + x)
        bad += not ok
    print("pairs %d, bytes %d, failures %d" % (len(PAIRS), sum(n for _, _, n in PAIRS), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
