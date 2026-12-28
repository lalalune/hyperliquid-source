"""RE-002 #11390: rebuild the B-tree insert_recursing at #115 0x1497040 (3,092 B).

Builds harness/ (rustc 1.95.0, cargo release, ThinLTO, jemalloc) twice in temporary directories,
reads the one legacy-mangled insert_recursing symbol of the linked probe and compares it with the
complete #115 .eh_frame FDE extent. RIP-relative and external rel32 fields are masked; each is
checked by what it names in both files: GOT slots by target symbol, panic Locations by
library path, line and column, assertion literals by text, PLT stubs by name and the two drop
glue callees by their own bodies. The run checks records.json and bodies.bin; --write refreshes
them. Never executes the node or the probe.
"""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
import hashlib
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x1497040
PART = "insert_recursing"


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.elf = ELFFile(open(path, "rb"))
        self.rel = {}
        sec = self.elf.get_section_by_name(".rela.dyn")
        if sec is not None:
            for r in sec.iter_relocations():
                if r["r_info_type"] == 8:
                    self.rel[r["r_offset"]] = r["r_addend"]
        self.syms = {}
        tab = self.elf.get_section_by_name(".symtab")
        if tab is not None:
            for s in tab.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]:
                    self.syms[s.name] = (s["st_value"], s["st_size"])

    def read(self, va, n):
        for s in self.elf.iter_segments():
            if s["p_type"] == "PT_LOAD" and s["p_vaddr"] <= va and va + n <= s["p_vaddr"] + s["p_filesz"]:
                o = s["p_offset"] + va - s["p_vaddr"]
                return self.data[o:o + n]
        raise ValueError("unmapped %#x" % va)

    def word(self, va):
        return self.rel.get(va, struct.unpack("<Q", self.read(va, 8))[0])

    def symbol(self, part):
        hits = [(n, v) for n, v in self.syms.items() if part in n]
        if len(hits) != 1:
            raise ValueError("symbol %s: %d hits" % (part, len(hits)))
        return hits[0]

def masked(code, rows):
    b = bytearray(code)
    for r in rows:
        b[r["offset"]:r["offset"] + 4] = bytes(4)
    return bytes(b)

def ident(name):
    """Last identifier of a v0 or legacy Rust symbol, or the name itself."""
    if name.startswith("_R"):
        last = None
        k = 2
        while k < len(name):
            if name[k].isdigit():
                j = k
                while j < len(name) and name[j].isdigit():
                    j += 1
                n = int(name[k:j])
                last = name[j:j + n]
                k = j + n
            else:
                k += 1
        return last or name
    if name.startswith("_ZN"):
        return name.split("17h")[0].rstrip("E")[-40:]
    return name


def dynamic(img):
    out = {}
    for name in (".rela.dyn", ".rela.plt"):
        sec = img.elf.get_section_by_name(name)
        if sec is None:
            continue
        dsym = img.elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            if r["r_info_type"] in (6, 7) and r["r_info_sym"]:
                out[r["r_offset"]] = dsym.get_symbol(r["r_info_sym"]).name
    return out


def plt_names(img):
    """PLT stub address -> imported name, from .rela.plt order (16-byte .plt entries after a 16-byte header) or .plt.sec."""
    out = {}
    rp = img.elf.get_section_by_name(".rela.plt")
    if rp is None:
        return out
    dsym = img.elf.get_section(rp["sh_link"])
    names = [dsym.get_symbol(r["r_info_sym"]).name for r in rp.iter_relocations()]
    slots = [r["r_offset"] for r in rp.iter_relocations()]
    plt = img.elf.get_section_by_name(".plt")
    code = img.read(plt["sh_addr"], plt["sh_size"])
    for off in range(0, len(code) - 6):
        if code[off:off + 2] == bytes([0xff, 0x25]):
            va = plt["sh_addr"] + off
            slot = va + 6 + struct.unpack_from("<i", code, off + 2)[0]
            if slot in slots:
                out[va] = names[slots.index(slot)]
    return out


def fields(code, va):
    """RIP-relative operands and rel32 calls or jumps that leave the function."""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    out = []
    for i in md.disasm(code, va):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                kind = 2 if i.mnemonic == "lea" else 9
                out.append(dict(offset=i.address - va + i.disp_offset, kind=kind, mnemonic=i.mnemonic,
                                destination=i.address + i.size + op.mem.disp))
            elif i.mnemonic in ("call", "jmp") and op.type == X86_OP_IMM and not va <= op.imm < va + len(code):
                out.append(dict(offset=i.address - va + i.imm_offset, kind=4, mnemonic=i.mnemonic, destination=op.imm))
    return out


class Side:
    def __init__(self, img, windows=None):
        self.img, self.dyn, self.plt = img, dynamic(img), plt_names(img)
        self.by_va = {v: n for n, (v, s) in img.syms.items()}
        self.windows = windows


def location(img, va):
    p = img.word(va)
    n, line, col = struct.unpack("<QII", img.read(va + 8, 16))
    path = img.read(p, n).decode()
    return path[path.index("library/"):], line, col


def body(img, va, n):
    code = img.read(va, n)
    return masked(code, fields(code, va))


def literal_len(code, va, offset):
    """Length operand of the nearest mov esi, imm (two before or three after the lea at this field)."""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    seq = list(md.disasm(code, va))
    k = [j for j, i in enumerate(seq) if i.address - va <= offset < i.address - va + i.size][0]
    near = list(reversed(seq[max(0, k - 2):k])) + seq[k + 1:k + 4]
    for i in near:
        if i.mnemonic == "mov" and i.op_str.startswith("esi, "):
            return int(i.op_str.split(", ")[1], 0)
    raise ValueError("no length for literal at %d" % offset)


def referents(node, probe, ncode, pcode, pva, nfields, pfields, ext):
    out = []
    for a, b in zip(nfields, pfields, strict=True):
        assert (a["offset"], a["kind"], a["mnemonic"]) == (b["offset"], b["kind"], b["mnemonic"])
        row = dict(offset=a["offset"], node=hex(a["destination"]))
        if a["kind"] == 9:
            if a["destination"] in node.dyn:
                assert node.dyn[a["destination"]] == probe.dyn[b["destination"]]
                row.update(got_import=node.dyn[a["destination"]])
            else:
                t, pt = node.img.rel[a["destination"]], probe.img.rel[b["destination"]]
                n = ext[t] - t
                pname = probe.by_va[pt]
                row.update(got_target=hex(t), got_symbol=ident(pname))
                if probe.img.syms[pname][1] == n and body(node.img, t, n) == body(probe.img, pt, n):
                    row.update(callee_body="equal outside its own fields", callee_size=n)
                else:
                    hits = [w for w in node.windows if w["start"] == t and w["end"] == ext[t]]
                    assert len(hits) == 1 and ident(pname) in hits[0]["label"], [hex(t), pname]
                    row.update(callee_window=hits[0]["id"])
        elif a["kind"] == 4:
            if a["destination"] in node.plt:
                assert node.plt[a["destination"]] == probe.plt[b["destination"]]
                row.update(plt=node.plt[a["destination"]])
            else:
                n = ext[a["destination"]] - a["destination"]
                pname = probe.by_va[b["destination"]]
                assert probe.img.syms[pname][1] == n
                assert body(node.img, a["destination"], n) == body(probe.img, b["destination"], n)
                row.update(callee_size=n, callee_body="equal outside its own fields", probe_symbol=pname.split("17h")[0])
        elif a["destination"] in node.img.rel:
            la, lb = location(node.img, a["destination"]), location(probe.img, b["destination"])
            assert la == lb, (la, lb)
            row.update(location="%s:%d:%d" % la)
        else:
            n = literal_len(ncode, START, a["offset"])
            assert n == literal_len(pcode, pva, b["offset"])
            ta, tb = node.img.read(a["destination"], n), probe.img.read(b["destination"], n)
            assert ta == tb, (ta, tb)
            row.update(literal=ta.decode())
        out.append(row)
    return out


def build(tmp):
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q",
                    "--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", tmp],
                   check=True, env=env, stderr=subprocess.DEVNULL)
    return Path(tmp) / "release/probe"


def run():
    assert sha(NODE.read_bytes()) == NODE_SHA
    nimg = Image(NODE)
    _, fdes = fde_extents.eh_frame_records(nimg.data)
    ext = {f["start"]: f["end"] for f in fdes}
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    from byte_progress import load_registry
    node = Side(nimg, [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"])
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        imgs = [Image(build(d1)), Image(build(d2))]
    found = []
    for img in imgs:
        hits = [n for n in img.syms if n.startswith("_ZN") and PART in n]
        assert len(hits) == 1, hits
        pva, psz = img.syms[hits[0]]
        found.append([hits[0], pva, psz, body(img, pva, psz)])
    assert found[0][3] == found[1][3]
    name, pva, psz, src = found[0]
    probe = Side(imgs[0])
    end = ext[START]
    target = nimg.read(START, end - START)
    pcode = imgs[0].read(pva, psz)
    assert psz == len(target), [psz, len(target)]
    nf, pf = fields(target, START), fields(pcode, pva)
    assert src == masked(target, nf)
    refs = referents(node, probe, target, pcode, pva, nf, pf, ext)
    rec = dict(id="node115-crate-map-insert-%x" % START, start=START, end=end, size=end - START,
               symbol=name.split("17h")[0], source_offset=0, target_body_sha256=sha(target), source_body_sha256=sha(src),
               raw_equal_bytes=sum(x == y for x, y in zip(pcode, target)),
               relocations=[dict(offset=f["offset"], kind=f["kind"], width=4, addend=-4) for f in nf], referents=refs)
    return dict(target_sha256=NODE_SHA, toolchain="rustc 1.95.0, cargo release, lto=thin, jemalloc 0.6.0",
                records=[rec], totals=dict(windows=1, bytes=rec["size"])), src


def controls(doc, code):
    nimg = Image(NODE)
    for r in doc["records"]:
        src = code[r["source_offset"]:r["source_offset"] + r["size"]]
        t = masked(nimg.read(r["start"], r["size"]), r["relocations"])
        assert src == t
        mask = {f["offset"] + k for f in r["relocations"] for k in range(4)}
        for i in set(range(r["size"])) - mask:
            assert src[:i] + bytes([src[i] ^ 1]) + src[i + 1:] != t
        assert masked(nimg.read(r["start"] + 1, r["size"]), r["relocations"]) != src
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    print("node115", NODE_SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    doc, code = run()
    r = doc["records"][0]
    print("two probe builds agree outside their fields")
    print("%x..%x %d B raw_equal %d, equal outside %d fields" % (r["start"], r["end"], r["size"], r["raw_equal_bytes"], len(r["relocations"])))
    for x in r["referents"]:
        rest = {k: v for k, v in x.items() if k not in ("offset", "node")}
        print("  +%d %s %s" % (x["offset"], x["node"], rest))
    controls(doc, code)
    print("controls: every unmasked bit-0 flip and a one-byte VA shift rejected")
    print("totals", doc["totals"])
    if args.write:
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        (HERE / "bodies.bin").write_bytes(code)
    else:
        assert json.loads((HERE / "records.json").read_text(encoding="utf-8")) == doc
        assert (HERE / "bodies.bin").read_bytes() == code
        print("records.json and bodies.bin reproduce")


if __name__ == "__main__":
    main()
