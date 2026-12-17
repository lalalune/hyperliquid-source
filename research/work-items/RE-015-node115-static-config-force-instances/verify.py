"""RE-015 (#3909): LazyLock force-closure instances that STATIC_CONFIG consumers use in node #115.

Static analysis only (reads artifacts/node/115/hl-node, never executes it).
Usage: python3 verify.py [--write]   (default: recompute and compare with records.json)
"""

from __future__ import annotations

import bisect
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REF_CALL_MUT = 0x1774BF0
REF_SHIM = 0x1774C80
REF_VTABLE = 0x6411220
CGU_LO, CGU_HI = 0x1772F80, 0x1778AD7
STATIC_CONFIG = 0x64F06C0
GOT_STATIC_CONFIG = 0x64E0918
GOT_ONCE_CALL = 0x64DF9F0
OTHER_LAZY = 0x64FD958
CALLEE_SAVED = ("rbx", "rbp", "r12", "r13", "r14", "r15")
WRITERS = ("mov", "lea", "add", "sub", "movabs", "pop", "xor", "and", "or", "imul", "shl", "shr", "movzx", "movsxd", "xchg")


def rip_target(ins) -> int | None:
    if "rip" not in ins.op_str:
        return None
    t = ins.op_str.split("rip")[1].strip(" ]").replace(" ", "")
    return ins.address + ins.size + (int(t, 16) if t else 0)


class Image:
    def __init__(self, data: bytes):
        self.data = data
        self.secs = fde_extents.sections(data)
        self.text = next(s for s in self.secs if s["name"] == ".text")
        _cies, fdes = fde_extents.eh_frame_records(data, self.secs)
        self.fdes = sorted((f for f in fdes if self.in_text(f["start"])), key=lambda f: f["start"])
        self.fde_starts = [f["start"] for f in self.fdes]
        self.by_start = {f["start"]: f for f in self.fdes}
        rela = next(s for s in self.secs if s["name"] == ".rela.dyn")
        self.relative = {}
        for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", data, o)
            if r_info & 0xFFFFFFFF == 8:
                self.relative[r_off] = r_add
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)

    def in_text(self, va: int) -> bool:
        return self.text["address"] <= va < self.text["address"] + self.text["size"]

    def read(self, va: int, n: int) -> bytes:
        for s in self.secs:
            if s["type"] != 8 and s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]:
                o = va - s["address"] + s["offset"]
                return self.data[o:o + n]
        raise KeyError(hex(va))

    def fde_of(self, va: int) -> dict:
        return self.fdes[bisect.bisect_right(self.fde_starts, va) - 1]

    def disasm(self, f: dict) -> list:
        return list(self.md.disasm(self.read(f["start"], f["end"] - f["start"]), f["start"]))

    def masked(self, va: int) -> tuple[bytes, bytes, list]:
        f = self.by_start[va]
        code = self.read(va, f["end"] - va)
        mask = bytearray(len(code))
        targets = []
        for x in self.md.disasm(code, va):
            t = rip_target(x)
            if t is None and x.op_str.startswith("0x") and x.size >= 5 and (x.mnemonic == "call" or x.mnemonic.startswith("j")):
                t = int(x.op_str, 16)
            if t is not None:
                for k in range(x.address - va + x.size - 4, x.address - va + x.size):
                    mask[k] = 1
                targets.append((x.mnemonic, t))
        return code, bytes(mask), targets


def location(img: Image, va: int) -> dict:
    ptr = img.relative.get(va)
    ln, = struct.unpack("<Q", img.read(va + 8, 8))
    line, col = struct.unpack("<II", img.read(va + 16, 8))
    return {"va": hex(va), "file_relative_target": hex(ptr) if ptr is not None else None,
            "file": img.read(ptr, ln).decode() if ptr is not None else None, "line": line, "col": col}


def vtable(img: Image, va: int) -> dict:
    head = struct.unpack("<QQQ", img.read(va, 24))
    return {"va": hex(va), "drop_size_align": list(head),
            "call_once": hex(img.relative[va + 24]) if va + 24 in img.relative else None,
            "call_mut": hex(img.relative[va + 32]) if va + 32 in img.relative else None}


def reg_source(ins: list, idx: int, reg: str):
    for y in reversed(ins[:idx]):
        dst = y.op_str.split(",")[0].strip()
        if dst == reg and (y.mnemonic in WRITERS or y.mnemonic.startswith("cmov")):
            return y
        if y.mnemonic == "call" and reg not in CALLEE_SAVED:
            return None
    return None


def analyse(img: Image) -> dict:
    ref = {"call_mut": img.masked(REF_CALL_MUT), "call_once": img.masked(REF_SHIM)}
    size = len(ref["call_mut"][0])
    assert size == len(ref["call_once"][0]) == 102, size
    assert ref["call_once"][0:2] == (ref["call_once"][0][:0] + ref["call_once"][0], ref["call_mut"][1]), "masks differ"
    assert all(m or a == b for a, b, m in zip(ref["call_once"][0], ref["call_mut"][0], ref["call_mut"][1])), "shim and call_mut differ"
    instances = collections.defaultdict(dict)
    for f in img.fdes:
        if f["end"] - f["start"] != size:
            continue
        code, mask, targets = img.masked(f["start"])
        rc, rm, _rt = ref["call_mut"]
        if mask == rm and all(m or a == b for a, b, m in zip(code, rc, mask)):
            instances[f["start"]] = {"targets": targets}
    by_vt = {}
    relro = next(s for s in img.secs if s["name"] == ".data.rel.ro")
    for off, add in img.relative.items():
        if add in instances and relro["address"] <= off < relro["address"] + relro["size"]:
            vt = off - 32
            v = vtable(img, vt)
            if v["drop_size_align"] == [0, 8, 8] and v["call_once"] and int(v["call_once"], 16) in instances and v["call_mut"] == hex(add):
                by_vt[vt] = v
    rows = []
    ref_targets = {k: [(m, t) for m, t in r[2]] for k, r in ref.items()}
    for vt in sorted(by_vt):
        v = by_vt[vt]
        row = {"vtable": v["va"], "call_once": v["call_once"], "call_mut": v["call_mut"],
               "in_constants_cgu": CGU_LO <= int(v["call_mut"], 16) < CGU_HI}
        for kind in ("call_once", "call_mut"):
            t = instances[int(v[kind], 16)]["targets"]
            same = [a == b for a, b in zip(t, ref_targets[kind])]
            row[kind + "_targets_equal_ref"] = f"{sum(same)}/{len(same)}"
            locs = [tt for (m, tt), s in zip(t, same) if not s]
            row[kind + "_differing_targets"] = [hex(x) for x in locs]
        loc_va = [tt for m, tt in instances[int(v["call_mut"], 16)]["targets"] if m == "lea"]
        row["location"] = location(img, loc_va[0]) if loc_va else None
        rows.append(row)
    return {"size": size, "instances": instances, "rows": rows, "vtables": sorted(by_vt)}


def cfg_defs(ins: list, idx: int, reg: str, depth: int = 0) -> set:
    """Reaching definitions of reg at ins[idx] by backward DFS over the FDE CFG.

    Returns a set of labels: "GOT_SC" for mov reg, [STATIC_CONFIG@GOT]; "entry" when a path reaches the
    function start without a definition; otherwise "def:<mnemonic>"."""
    addr_idx = {x.address: k for k, x in enumerate(ins)}
    preds = collections.defaultdict(list)
    for k, x in enumerate(ins):
        if x.mnemonic.startswith("j") and x.op_str.startswith("0x"):
            t = int(x.op_str, 16)
            if t in addr_idx:
                preds[addr_idx[t]].append(k)
        if k + 1 < len(ins) and x.mnemonic not in ("jmp", "ret", "ud2") and not x.mnemonic.startswith("int"):
            preds[k + 1].append(k)
    out, seen, stack = set(), set(), [(k, reg) for k in preds[idx]]
    while stack:
        k, r = stack.pop()
        if (k, r) in seen:
            continue
        seen.add((k, r))
        y = ins[k]
        dst = y.op_str.split(",")[0].strip()
        if y.mnemonic == "call" and r not in CALLEE_SAVED:
            out.add("def:call")
            continue
        if dst == r and (y.mnemonic in WRITERS or y.mnemonic.startswith("cmov")):
            src = y.op_str.split(",", 1)[1].strip() if "," in y.op_str else ""
            if y.mnemonic == "mov" and rip_target(y) == GOT_STATIC_CONFIG:
                out.add("GOT_SC")
            elif y.mnemonic == "mov" and re.fullmatch(r"r\w+", src) and depth < 4:
                out |= cfg_defs(ins, k, src, depth + 1)
            else:
                out.add("def:" + y.mnemonic)
            if not y.mnemonic.startswith("cmov"):
                continue
        if not preds[k]:
            out.add("entry")
        stack.extend((p, r) for p in preds[k])
    if not preds[idx]:
        out.add("entry")
    return out


def once_sites(img: Image, vtables: list[int]) -> dict:
    t0, base = img.text["offset"], img.text["address"]
    seg = img.data[t0:t0 + img.text["size"]]
    want = set(vtables)
    fde_hits = collections.defaultdict(set)
    sc_fdes = set()
    for m in re.finditer(rb"[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", seg):
        i = m.start()
        t = base + i + 7 + struct.unpack_from("<i", seg, i + 3)[0]
        if seg[i + 1] == 0x8D and t in want:
            fde_hits[img.fde_of(base + i)["start"]].add(t)
        elif seg[i + 1] == 0x8B and t == GOT_STATIC_CONFIG:
            sc_fdes.add(img.fde_of(base + i)["start"])
    per_vt = {vt: collections.Counter() for vt in vtables}
    proven_fdes = collections.defaultdict(set)
    for fs in sorted(fde_hits):
        f = img.by_start[fs]
        ins = img.disasm(f)
        for k, x in enumerate(ins):
            if x.mnemonic != "call" or rip_target(x) != GOT_ONCE_CALL:
                continue
            rcx = reg_source(ins, k, "rcx")
            vt = rip_target(rcx) if rcx is not None and rcx.mnemonic == "lea" else None
            if vt not in want:
                continue
            rdi = reg_source(ins, k, "rdi")
            cls = "unresolved"
            if rdi is not None and rdi.mnemonic == "add" and rdi.op_str == "rdi, 0x50":
                defs = cfg_defs(ins, ins.index(rdi), "rdi")
                cls = "STATIC_CONFIG" if defs == {"GOT_SC"} else ("partial_GOT_SC" if "GOT_SC" in defs else "unresolved")
            elif rdi is not None and rdi.mnemonic == "lea":
                d = rip_target(rdi)
                mm = re.fullmatch(r"rdi, \[(\w+) \+ 0x50\]", rdi.op_str)
                if d is not None:
                    cls = "STATIC_CONFIG" if d == STATIC_CONFIG + 0x50 else "other_static:" + hex(d)
                elif mm:
                    defs = cfg_defs(ins, ins.index(rdi), mm.group(1))
                    if defs == {"GOT_SC"}:
                        cls = "STATIC_CONFIG"
                    elif "GOT_SC" in defs:
                        cls = "partial_GOT_SC"
                    else:
                        cls = "unresolved"
            per_vt[vt][cls] += 1
            if cls == "STATIC_CONFIG":
                proven_fdes[vt].add(fs)
    return {
        "static_config_got_fdes": len(sc_fdes),
        "per_vtable": {hex(vt): dict(sorted(per_vt[vt].items())) for vt in vtables},
        "proven_static_config_fdes_per_vtable": {hex(vt): len(proven_fdes[vt]) for vt in vtables},
        "proven_fdes_inside_got_consumers": len(set().union(*proven_fdes.values()) & sc_fdes) if proven_fdes else 0,
        "fdes_with_vtable_lea_and_static_config_got": {hex(vt): sum(1 for fs, vs in fde_hits.items() if vt in vs and fs in sc_fdes) for vt in vtables},
        "fdes_with_vtable_lea": {hex(vt): sum(1 for vs in fde_hits.values() if vt in vs) for vt in vtables},
        "proven_fdes_total": len(set().union(*proven_fdes.values())) if proven_fdes else 0,
    }


def noreturn(img: Image, t: int, memo: dict) -> bool:
    """True when the FDE starting at t has no ret and every jmp stays inside it or reaches another noreturn FDE."""
    if t in memo:
        return memo[t]
    memo[t] = False
    if not img.in_text(t) or t not in img.by_start:
        return False
    f = img.by_start[t]
    res = True
    for x in img.disasm(f):
        if x.mnemonic == "ret" or (x.mnemonic == "jmp" and not x.op_str.startswith("0x")):
            res = False
            break
        if x.mnemonic == "jmp":
            a = int(x.op_str, 16)
            if not f["start"] <= a < f["end"] and not noreturn(img, a, memo):
                res = False
                break
    memo[t] = res
    return res


def callee(img: Image, x) -> int | None:
    t = rip_target(x)
    if t is not None and x.op_str.startswith("qword ptr"):
        return img.relative.get(t)
    if x.op_str.startswith("0x"):
        return int(x.op_str, 16)
    return None


def cfg_defs_nr(img: Image, ins: list, idx: int, reg: str, memo: dict, depth: int = 0) -> set:
    """cfg_defs with calls to noreturn callees (resolved through .rela.dyn GOT slots) ending their block.

    Labels: ("GOT_SC",), ("entry",), ("call",) or ("def", index) for any other writer."""
    addr_idx = {x.address: k for k, x in enumerate(ins)}
    preds = collections.defaultdict(list)
    for k, x in enumerate(ins):
        if x.mnemonic.startswith("j") and x.op_str.startswith("0x"):
            t = int(x.op_str, 16)
            if t in addr_idx:
                preds[addr_idx[t]].append(k)
        dead = x.mnemonic == "call" and (lambda c: c is not None and noreturn(img, c, memo))(callee(img, x))
        if k + 1 < len(ins) and x.mnemonic not in ("jmp", "ret", "ud2") and not x.mnemonic.startswith("int") and not dead:
            preds[k + 1].append(k)
    out, seen, stack = set(), set(), [(k, reg) for k in preds[idx]]
    while stack:
        k, r = stack.pop()
        if (k, r) in seen:
            continue
        seen.add((k, r))
        y = ins[k]
        dst = y.op_str.split(",")[0].strip()
        if y.mnemonic == "call" and r not in CALLEE_SAVED:
            out.add(("call",))
            continue
        if dst == r and (y.mnemonic in WRITERS or y.mnemonic.startswith("cmov")):
            src = y.op_str.split(",", 1)[1].strip() if "," in y.op_str else ""
            if y.mnemonic == "mov" and rip_target(y) == GOT_STATIC_CONFIG:
                out.add(("GOT_SC",))
            elif y.mnemonic == "mov" and re.fullmatch(r"r\w+", src) and depth < 4:
                out.update(cfg_defs_nr(img, ins, k, src, memo, depth + 1))
            else:
                out.add(("def", k))
            if not y.mnemonic.startswith("cmov"):
                continue
        if not preds[k]:
            out.add(("entry",))
        stack.extend((p, r) for p in preds[k])
    if not preds[idx]:
        out.add(("entry",))
    return out


def classify_nr(img: Image, ins: list, k: int, memo: dict) -> str:
    """Class of the Once::call receiver rdi at ins[k]: every reaching definition must be STATIC_CONFIG+0x50,
    either lea rdi,[rip+STATIC_CONFIG+0x50] or (add R,0x50 / lea R,[B+0x50]) whose base only reaches GOT_SC."""
    kinds = set()
    for d in cfg_defs_nr(img, ins, k, "rdi", memo):
        if d[0] != "def":
            kinds.add("unresolved")
            continue
        y = ins[d[1]]
        t = rip_target(y)
        m = re.fullmatch(r"(\w+), (?:0x50|\[(\w+) \+ 0x50\])", y.op_str)
        if y.mnemonic == "lea" and t is not None:
            kinds.add("STATIC_CONFIG" if t == STATIC_CONFIG + 0x50 else "other_static:" + hex(t))
        elif m and y.mnemonic in ("add", "lea") and "rip" not in y.op_str and (y.mnemonic == "lea") == (m.group(2) is not None):
            base = m.group(2) or m.group(1)
            kinds.add("STATIC_CONFIG" if cfg_defs_nr(img, ins, d[1], base, memo) == {("GOT_SC",)} else "unresolved")
        else:
            kinds.add("unresolved")
    return kinds.pop() if len(kinds) == 1 else "unresolved"


def vtable_arg(ins: list, k: int) -> int | None:
    """rip-relative lea that reaches rcx at ins[k], following up to 4 register-to-register movs."""
    reg, idx = "rcx", k
    for _ in range(5):
        y = reg_source(ins, idx, reg)
        if y is None:
            return None
        if y.mnemonic == "lea":
            return rip_target(y)
        src = y.op_str.split(",", 1)[1].strip() if "," in y.op_str else ""
        if y.mnemonic != "mov" or not re.fullmatch(r"r\w+", src):
            return None
        reg, idx = src, ins.index(y)
    return None


def once_sites_nr(img: Image, vtables: list[int]) -> dict:
    """Second pass: every Once::call site whose rcx is one of the force vtables, classified by classify_nr."""
    t0, base = img.text["offset"], img.text["address"]
    seg = img.data[t0:t0 + img.text["size"]]
    want = set(vtables)
    fdes, sc_fdes = set(), set()
    for m in re.finditer(rb"[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", seg):
        i = m.start()
        t = base + i + 7 + struct.unpack_from("<i", seg, i + 3)[0]
        if seg[i + 1] == 0x8D and t in want:
            fdes.add(img.fde_of(base + i)["start"])
        elif seg[i + 1] == 0x8B and t == GOT_STATIC_CONFIG:
            sc_fdes.add(img.fde_of(base + i)["start"])
    memo: dict = {}
    per_vt = {vt: collections.Counter() for vt in vtables}
    proven = collections.defaultdict(set)
    for fs in sorted(fdes):
        ins = img.disasm(img.by_start[fs])
        for k, x in enumerate(ins):
            if x.mnemonic != "call" or rip_target(x) != GOT_ONCE_CALL:
                continue
            vt = vtable_arg(ins, k)
            if vt not in want:
                continue
            cls = classify_nr(img, ins, k, memo)
            per_vt[vt][cls] += 1
            if cls == "STATIC_CONFIG":
                proven[vt].add(fs)
    allp = set().union(*proven.values()) if proven else set()
    return {
        "per_vtable": {hex(vt): dict(sorted(per_vt[vt].items())) for vt in vtables},
        "proven_static_config_fdes_per_vtable": {hex(vt): len(proven[vt]) for vt in vtables},
        "proven_fdes_total": len(allp),
        "proven_fdes_inside_got_consumers": len(allp & sc_fdes),
        "got_consumer_fdes_without_force_site": len(sc_fdes - allp),
        "noreturn_callees": sorted(hex(t) for t, r in memo.items() if r),
    }


def lazy_words(img: Image, base: int) -> list[str]:
    out = []
    for o in range(0, 0x58, 8):
        if base + o in img.relative:
            out.append("R" + hex(img.relative[base + o]))
        else:
            out.append(hex(struct.unpack("<Q", img.read(base + o, 8))[0]))
    return out


def summarise(img: Image) -> dict:
    a = analyse(img)
    rows = a["rows"]
    s = once_sites(img, a["vtables"])
    locs = {(r["location"]["file"], r["location"]["line"], r["location"]["col"], r["location"]["file_relative_target"]) for r in rows}
    return {
        "target_sha256": TARGET_SHA256,
        "reference_pair": {"call_once": hex(REF_SHIM), "call_mut": hex(REF_CALL_MUT), "vtable": hex(REF_VTABLE), "fde_size": a["size"]},
        "instances_equal_masked": len(a["instances"]),
        "instances_not_in_vtables": sorted(hex(x) for x in set(a["instances"]) - {int(r[k], 16) for r in rows for k in ("call_once", "call_mut")}),
        "vtables": len(rows),
        "vtables_outside_constants_cgu": sum(not r["in_constants_cgu"] for r in rows),
        "bytes_outside_constants_cgu": 2 * a["size"] * sum(not r["in_constants_cgu"] for r in rows),
        "distinct_locations": [list(x) for x in sorted(locs)],
        "only_location_differs": all(r["in_constants_cgu"] or r["call_mut_differing_targets"] == r["call_once_differing_targets"] == [r["location"]["va"]] for r in rows),
        "once_call_sites": s,
        "once_call_sites_noreturn_cfg": once_sites_nr(img, a["vtables"]),
        "lazy_lock_words": {hex(b): lazy_words(img, b) for b in (STATIC_CONFIG, OTHER_LAZY)},
        "rows": rows,
    }


def main() -> int:
    data = (ROOT / TARGET_REL).read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET_SHA256, "target hash mismatch"
    out = summarise(Image(data))
    text = json.dumps(out, indent=1, sort_keys=True) + "\n"
    rec = HERE / "records.json"
    if "--write" in sys.argv:
        rec.write_text(text)
    else:
        assert rec.read_text() == text, "records.json differs from recomputation"
    short = {k: v for k, v in out.items() if k != "rows"}
    print(json.dumps(short, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
