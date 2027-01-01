#!/usr/bin/env python3
"""RE-010 #3924/#3925: #115 0x55faa80 is the timed router compiled for a second state layout.

Static analysis of the pinned #115 bytes only; nothing is executed. Three same-size function pairs are decoded
over their complete FDEs with Capstone and aligned instruction by instruction:

    timed router      0x55faa80 (second) / 0x55f99b0 (matched by RE-010-node115-router-mode-guard)
    its only caller   0x551cb40          / 0x5536770
    action router     0x54a2f90          / 0x54a3a00

Every differing operand must be a call destination, the function's own 92-entry jump table, or a displacement or
immediate exactly SHIFT (0xb70) larger on the second side; anything else fails. The two jump tables must have equal
landing offsets. Exact rel32 call sites are pinned up to the two block engines 0x5a06600 and 0x5a04e40.

The Rust check reuses the timed-router source of RE-010-node115-router-mode-guard (all inputs pinned by SHA-256).
Its pinned unplaced body (rebuilt.hex) is the unshifted control: it must differ from 0x55faa80 outside the 98
relocation fields exactly inside the shifted operands. rebuild.json holds the body rustc 1.95.0 emits when the
State padding before `mode` is SHIFT bytes longer; it must equal 0x55faa80 at every non-relocation byte. Each
relocation field of 0x55faa80 is resolved and paired with the matched router's destination. Corruption controls
edit in-memory copies of the image; each must be caught by the check named for it.

    python3 research/work-items/RE-010-node115-timed-router-second-instance/verify.py            # static
    python3 research/work-items/RE-010-node115-timed-router-second-instance/verify.py --rebuild  # + rustc
    (--write regenerates records.json, and rebuild.json when combined with --rebuild)
"""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from capstone import x86

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import SHA256, load_image  # noqa: E402

GUARD = HERE.parent / "RE-010-node115-router-mode-guard"
ALIGNED = HERE.parent / "RE-010-node115-dispatch-switches-aligned"
PINS = {
    GUARD / "records.json": "49e7165f3b6e405d5f3b215dc05e29f196d953369e743c207c1d92510ac75dec",
    GUARD / "rebuilt.hex": "cdb50a1c18f7033b32c31ac0cdd0e08bf6e588c3714bffd342d0e3fb3a7653b2",
    GUARD / "verify.py": "594afb77b1d6f2bd1913efc366d065f8b0e755ce2c2710628bbc14446f4de63e",
    GUARD / "modify.rs": "7b20fc6ed1559388ba408940810a794e98423896fd7f51a9b429b99519502b2a",
    ALIGNED / "roots.rs": "84a95d1e7487dafd674b36ecfac5f3bab3584525cbc69a1da6bdae354e292488",
    ALIGNED / "slots.rs": "2c841acffcfa2522dbefa4dffb6e1595f53d8745fbf48e1e099d9cd898769158",
    ALIGNED / "cases.rs": "13b7b4c80a18c23ce40b37150d5ee7f4f1a344bafccb4b9f3654e8af5ba02a47",
    ALIGNED / "dispatch_aligned.rs": "5b5f76b2e1bc0a13d67096f3151f07fb1ac43178300912818827718ba3985243",
    ALIGNED / "verify.py": "861b5f71c6850a44082816f73c459ecfaa1bf93cc909b9a30412808a1cd948aa",
}
RECORDS = HERE / "records.json"
REBUILD = HERE / "rebuild.json"
HEXFILE = HERE / "rebuilt.hex"
WINDOW = HERE / "window.json"

SHIFT = 0xB70
PRE2 = "    pre2: [u8; 0xb9a - 0x6c],\n"            # roots.rs State padding between `time` and `mode`
PRE2_SHIFTED = "    pre2: [u8; 0xb9a + 0xb70 - 0x6c],\n"
PLT = (0x63F0A30, 0x63F0A30 + 0x1170)              # .plt of #115 (readelf -S)
TABLE_ENTRIES = 92
PAIRS = (
    ("timed router", 0x55FAA80, 0x55F99B0),
    ("timed router caller", 0x551CB40, 0x5536770),
    ("action router", 0x54A2F90, 0x54A3A00),
)
# Jump-table lea site (offset in the function) and the table each side loads.
TABLES = {"timed router": (0x6B, 0x927C78, 0x927B08), "action router": (0x7C, 0x92671C, 0x92688C)}
# Every rel32 call site of each function in .text, as (site, containing FDE start). None is address-taken.
CALLERS = {
    0x55FAA80: ((0x551D1E4, 0x551CB40), (0x55FB827, 0x55FAA80)),
    0x55F99B0: ((0x5536E14, 0x5536770), (0x55FA757, 0x55F99B0)),
    0x551CB40: ((0x54A385D, 0x54A2F90),),
    0x5536770: ((0x54A42CD, 0x54A3A00),),
    0x54A2F90: ((0x55F4ABB, 0x55F4760), (0x55F4C8C, 0x55F4760), (0x56052EA, 0x5601E50), (0x5866FDA, 0x5866CB0),
                (0x586702E, 0x5866CB0)),
    0x54A3A00: ((0x55F50B4, 0x55F4D60), (0x55F5281, 0x55F4D60), (0x56092D9, 0x5605EE0), (0x5863E1C, 0x5863AB0),
                (0x5863E64, 0x5863AB0)),
    0x5601E50: ((0x5486D62, 0x5486720), (0x548726D, 0x5486720)),
    0x5605EE0: ((0x5489EA6, 0x54897E0), (0x548A3AD, 0x54897E0)),
    0x5486720: ((0x5A06DB6, 0x5A06600),),
    0x54897E0: ((0x5A055B0, 0x5A04E40),),
}


class CheckFailed(Exception):
    pass


def require(condition, family, text):
    if not condition:
        raise CheckFailed("%s: %s" % (family, text))


def sha(data):
    return hashlib.sha256(data).hexdigest()


class View:
    """Image bytes, optionally edited in memory, with decode helpers."""

    def __init__(self, image, edits=None):
        self.image = image
        self.blob = bytearray(image.blob)
        for va, value in (edits or {}).items():
            self.blob[image.offset(va)] = value
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def read(self, va, size):
        at = self.image.offset(va)
        return bytes(self.blob[at:at + size])

    def decode(self, start):
        start, end = self.image.exact_fde(start)
        return start, end, list(self.md.disasm(self.read(start, end - start), start))

    def fde_size(self, va):
        try:
            start, end = self.image.exact_fde(va)
        except Exception:
            return None
        return end - start


def operands(ins):
    out = []
    branch = ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)
    for op in ins.operands:
        if op.type == x86.X86_OP_IMM:
            out.append(("target" if branch else "imm", op.imm))
        elif op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            out.append(("rip", ins.address + ins.size + op.mem.disp))
        elif op.type == x86.X86_OP_MEM:
            out.append(("disp", (op.mem.base, op.mem.index, op.mem.scale, op.mem.disp)))
        else:
            out.append(("reg", op.reg))
    return out


def compare(view, role, a, b):
    sa, ea, ia = view.decode(a)
    sb, eb, ib = view.decode(b)
    require(ea - sa == eb - sb and len(ia) == len(ib), "alignment", "%s sizes %#x/%#x" % (role, ea - sa, eb - sb))
    result = {"second": "%#x..%#x" % (sa, ea), "matched": "%#x..%#x" % (sb, eb), "bytes": ea - sa,
              "instructions": len(ia), "identical_instructions": 0, "same_destination_reencoded": 0,
              "calls": [], "rip_differences": [], "shifted_operands": []}
    shifted, covered = [], 0
    for x, y in zip(ia, ib):
        off = x.address - sa
        require(off == y.address - sb and x.size == y.size and x.mnemonic == y.mnemonic,
                "alignment", "%s +%#x" % (role, off))
        covered += x.size
        if x.bytes == y.bytes:
            result["identical_instructions"] += 1
            continue
        ox, oy = operands(x), operands(y)
        require(len(ox) == len(oy), "alignment", "%s +%#x operand count" % (role, off))
        differs = False
        for (kx, vx), (ky, vy) in zip(ox, oy):
            require(kx == ky, "operand kinds", "%s +%#x" % (role, off))
            if kx == "target":
                local_a, local_b = sa <= vx < ea, sb <= vy < eb
                if local_a or local_b:
                    require(local_a and local_b and vx - sa == vy - sb, "local branches", "%s +%#x" % (role, off))
                elif vx != vy:
                    result["calls"].append(["+%#x" % off, x.mnemonic, "%#x" % vx, "%#x" % vy,
                                            view.fde_size(vx), view.fde_size(vy)])
                    differs = True
            elif kx == "rip":
                if vx != vy:
                    result["rip_differences"].append([off, vx, vy])
                    differs = True
            elif kx in ("disp", "imm"):
                if kx == "disp":
                    require(vx[:3] == vy[:3], "operand kinds", "%s +%#x base" % (role, off))
                    vx, vy = vx[3], vy[3]
                if vx != vy:
                    require(vx - vy == SHIFT, "field shift", "%s +%#x %#x -> %#x" % (role, off, vy, vx))
                    result["shifted_operands"].append(["+%#x" % off, x.mnemonic, kx, "%#x" % vy, "%#x" % vx])
                    shifted.append(off)
                    differs = True
            else:
                require(vx == vy, "operand kinds", "%s +%#x register" % (role, off))
        if not differs:
            result["same_destination_reencoded"] += 1
    require(covered == ea - sa, "alignment", "%s decode covers %d of %d bytes" % (role, covered, ea - sa))
    recursion = []
    for decoded, start in ((ia, sa), (ib, sb)):
        recursion.append([ins.address - start for ins in decoded
                          if ins.mnemonic == "call" and operands(ins)[0] == ("target", start)])
    require(recursion[0] == recursion[1], "local branches", "%s recursion %s" % (role, recursion))
    result["recursive_calls"] = ["+%#x" % off for off in recursion[0]]
    sizes = [row[4:] for row in result["calls"]]
    result["calls_equal_fde_size"] = sum(1 for s, m in sizes if s is not None and s == m)
    return result, shifted


def tables(view, role, result, a, b):
    """The only differing rip datum is the function's own 92-entry table; landing offsets agree."""
    site, table_a, table_b = TABLES[role]
    require(result["rip_differences"] == [[site, table_a, table_b]], "rip data", "%s %s" % (role, result["rip_differences"]))
    landings = []
    for table, start in ((table_a, a), (table_b, b)):
        end = view.image.exact_fde(start)[1]
        rows = [table + struct.unpack("<i", view.read(table + 4 * i, 4))[0] for i in range(TABLE_ENTRIES)]
        require(all(start <= row < end for row in rows), "jump table", "%s landing outside its function" % role)
        landings.append([row - start for row in rows])
    require(landings[0] == landings[1], "jump table", "%s landing offsets differ" % role)
    result["rip_differences"] = [["+%#x" % site, "%#x" % table_a, "%#x" % table_b]]
    return landings[0]


def callers(view):
    text = view.image.named[".text"]
    lo = text["address"]
    data = bytes(view.blob[text["offset"]:text["offset"] + text["size"]])
    sites = {target: [] for target in CALLERS}
    for match in re.finditer(b"\xe8", data):
        i = match.start()
        if i + 5 <= len(data):
            target = lo + i + 5 + struct.unpack_from("<i", data, i + 1)[0]
            if target in sites:
                sites[target].append(lo + i)
    relative = view.image.relative()
    taken = {value for value in relative.values()}
    out = {}
    for target, want in CALLERS.items():
        got = []
        for site in sites[target]:
            try:
                got.append((site, view.image.fde(site)[0]))
            except Exception:
                got.append((site, None))
        require(tuple(got) == want, "callers", "%#x callers %s" % (target, [(hex(s), f and hex(f)) for s, f in got]))
        require(target not in taken, "callers", "%#x is address-taken" % target)
        out["%#x" % target] = ["%#x in %#x" % pair for pair in got]
    return out


def guard_timed():
    for path, digest in PINS.items():
        require(sha(path.read_bytes()) == digest, "pins", str(path.relative_to(ROOT)))
    records = json.loads((GUARD / "records.json").read_text(encoding="utf-8"))
    timed = next(r for r in records["records"] if r["name"] == "timed")
    raw = bytes.fromhex("".join((GUARD / "rebuilt.hex").read_text(encoding="utf-8").split()))
    body = raw[timed["source_offset"]:timed["source_offset"] + timed["source_bytes"]]
    require(sha(body) == timed["source_body_sha256"], "pins", "guard timed body")
    return timed, body


def explained_by(view, start, offsets):
    by_offset = {ins.address - start: ins for ins in view.decode(start)[2]}
    return {off: set(range(off, off + by_offset[off].size)) for off in offsets}


def rust_bodies(view, rebuilt, landing, shifted):
    timed, unshifted = guard_timed()
    start, end = view.image.exact_fde(0x55FAA80)
    native = view.read(start, end - start)
    refs = timed["relocations"]
    fields = set()
    for r in refs:
        require(r["width"] == 4 and r["addend"] == -4, "rust body", "relocation shape")
        fields.update(range(r["offset"], r["offset"] + 4))
    build = rebuilt["shifted"]
    body = bytes.fromhex("".join(build["body"]))
    require(sha(body) == build["sha256"] and len(body) == build["bytes"], "rebuild", "shifted body digest")
    require(rebuilt["unshifted_sha256"] == timed["source_body_sha256"], "rebuild", "unshifted build is not the guard body")
    require(build["symbol"] == timed["source_symbol"], "rebuild", "symbol")
    require(build["relocations"] == [[r["offset"], r["kind"], r["method"]] for r in refs], "rebuild", "relocations")
    require(build["jumps"] == landing == timed["jumps"], "jump table", "rebuilt landing offsets differ")
    require(all(body[r["offset"]:r["offset"] + 4] == bytes(4) for r in refs), "rebuild", "placed field in object")
    diffs = {}
    for name, candidate in (("unshifted", unshifted), ("shifted", body)):
        require(len(candidate) == len(native), "rust body", "%s length" % name)
        diffs[name] = [i for i in range(len(native)) if i not in fields and native[i] != candidate[i]]
    require(not diffs["shifted"], "rust body", "shifted build differs at %s" % [hex(i) for i in diffs["shifted"]])
    spans = explained_by(view, start, shifted)
    inside = set().union(*spans.values())
    require(all(i in inside for i in diffs["unshifted"]), "rust body", "unshifted control: unexplained difference")
    require(all(span & set(diffs["unshifted"]) for span in spans.values()), "rust body",
            "unshifted control: a shifted operand equals the guard body")
    callees, counts = [], {"plt32_distinct_equal_fde_size": 0, "plt32_distinct_other_size": 0,
                           "plt32_same_destination": 0, "data_same": 0}
    for r in refs:
        resolved = start + r["offset"] + 4 + struct.unpack("<i", native[r["offset"]:r["offset"] + 4])[0]
        matched = int(r["target_va"], 16)
        row = [r["offset"], {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}[r["kind"]], r["method"],
               "%#x" % resolved, "%#x" % matched]
        if r["kind"] == 4 and PLT[0] <= matched < PLT[1]:
            require(resolved == matched, "callees", "%s %#x != %#x" % (r["method"], resolved, matched))
            row.append("plt")
            counts["plt32_same_destination"] += 1
        elif r["kind"] == 4:
            sizes = [view.fde_size(resolved), view.fde_size(matched)]
            require(None not in sizes, "callees", "%s destination is not an FDE start" % r["method"])
            row.extend(sizes)
            if resolved == matched:
                counts["plt32_same_destination"] += 1
            else:
                counts["plt32_distinct_equal_fde_size" if sizes[0] == sizes[1] else "plt32_distinct_other_size"] += 1
        elif r["method"] == "jump_table":
            require((resolved, matched) == TABLES["timed router"][1:], "callees", "jump table field")
        else:
            require(resolved == matched, "callees", "%s %#x != %#x" % (r["method"], resolved, matched))
            counts["data_same"] += 1
        callees.append(row)
    return {"relocation_fields": len(refs), "non_field_bytes": len(native) - len(fields),
            "unshifted_control_differences": len(diffs["unshifted"]), "shifted_build_differences": 0,
            "unshifted_control_offsets": ["+%#x" % i for i in diffs["unshifted"]], "fields": callees, **counts}


def analyse(view, rebuilt):
    out = {"pairs": {}}
    for role, a, b in PAIRS:
        result, shifted = compare(view, role, a, b)
        if role in TABLES:
            result["landing_offsets"] = tables(view, role, result, a, b)
        else:
            require(not result["rip_differences"], "rip data", "%s rip differences" % role)
        out["pairs"][role] = result
        if role == "timed router":
            require(result["recursive_calls"] == ["+0xda7"], "local branches", "%s" % result["recursive_calls"])
            timed_shifted, landing = shifted, result["landing_offsets"]
    out["rust_timed_body"] = rust_bodies(view, rebuilt, landing, timed_shifted)
    out["callers"] = callers(view)
    return out


def build_timed(guard, roots):
    rust = ["rustc", "+1.95.0", *guard.d.FLAGS]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = pathlib.Path(tmp)
        for name in ("slots.rs", "cases.rs"):
            (path / name).write_bytes((ALIGNED / name).read_bytes())
        (path / "roots.rs").write_text(roots, encoding="utf-8")
        (path / "dispatch_aligned.rs").write_text(guard.source(), encoding="utf-8")
        subprocess.run([*rust, "--crate-type=rlib", "slots.rs", "-o", "libslots.rlib"], cwd=path, check=True)
        subprocess.run([*rust, "--extern", "slots=libslots.rlib", "roots.rs", "--crate-type=bin", "--emit=obj",
                        "-o", "roots.o"], cwd=path, check=True)
        return guard.d.Object((path / "roots.o").read_bytes()).function("timed")


def rebuild():
    guard_timed()  # pins every input before any of it is loaded or compiled
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).splitlines()
    require("release: 1.95.0" in version and "LLVM version: 22.1.2" in version, "rebuild", "toolchain")
    spec = importlib.util.spec_from_file_location("router_mode_guard", GUARD / "verify.py")
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    roots = (ALIGNED / "roots.rs").read_text(encoding="utf-8")
    require(roots.count(PRE2) == 1, "rebuild", "pre2 field")
    _, plain, _, _ = build_timed(guard, roots)
    first = build_timed(guard, roots.replace(PRE2, PRE2_SHIFTED))
    require(first == build_timed(guard, roots.replace(PRE2, PRE2_SHIFTED)), "rebuild", "nondeterministic build")
    symbol, body, jumps, refs = first
    return {"rustc": version, "flags": guard.d.FLAGS, "patch": {"file": "roots.rs", "from": PRE2.strip(),
                                                                 "to": PRE2_SHIFTED.strip()},
            "unshifted_sha256": sha(plain),
            "shifted": {"symbol": symbol, "bytes": len(body), "sha256": sha(body), "jumps": jumps,
                        "relocations": [[r["offset"], r["kind"], r["method"]] for r in refs],
                        "body": [body[i:i + 64].hex() for i in range(0, len(body), 64)]}}


def controls(image):
    def byte(va, delta=0, value=None):
        old = image.blob[image.offset(va)]
        return {va: value if value is not None else (old + delta) & 0xFF}
    return (
        ("state displacement +8", "field shift", byte(0x55FAA80 + 0x2F6 + 3, 8)),       # cmp [r15+0x4e1d]
        ("table entry", "jump table", byte(0x927C78 + 4 * 7, 1)),
        ("local branch", "local branches", byte(0x55FAA80 + 0x52, 2)),                   # jmp +0x58, rel8
        ("slot call redirected", "rip data", byte(0x55FAA80 + 0x3A, 8)),                 # call [0x64e1028]
        # The same immediate edited in both routers: invisible to the pair comparison, not to the Rust build.
        ("immediate in both", "rust body", {**byte(0x55FAA80 + 0x54, 1), **byte(0x55F99B0 + 0x54, 1)}),
        ("recursion to matched", "local branches",
         dict(zip(range(0x55FB828, 0x55FB82C), struct.pack("<i", 0x55F99B0 - 0x55FB82C)))),
        # A further rel32 call to 0x55faa80 written into the padding after its FDE.
        ("extra caller", "callers",
         dict(zip(range(0x55FBB49, 0x55FBB4E), b"\xe8" + struct.pack("<i", 0x55FAA80 - 0x55FBB4E)))),
    )


def run_controls(image, rebuilt):
    found = {}
    for name, family, edits in controls(image):
        try:
            analyse(View(image, edits), rebuilt)
        except CheckFailed as failure:
            found[name] = str(failure).split(":")[0]
            if found[name] != family:
                raise SystemExit("control %s caught by %s, expected %s" % (name, found[name], family))
            continue
        raise SystemExit("control %s was not caught" % name)
    return found


def window_texts(image, rebuilt):
    """Registry inputs: the rustc body as hex, and its 98 fields with the destinations read from 0x55faa80."""
    from byte_progress import compare
    shifted = rebuilt["shifted"]
    body = bytes.fromhex("".join(shifted["body"]))
    start, end = image.exact_fde(0x55FAA80)
    require((start, end) == (0x55FAA80, 0x55FBB49), "window", "FDE extent")
    require(sha(body) == shifted["sha256"] and len(body) == shifted["bytes"] == end - start, "window", "body")
    target = bytes(image.blob[image.offset(start):image.offset(end)])
    rows = []
    for offset, kind, binding in shifted["relocations"]:
        require(kind in (2, 4, 9) and body[offset:offset + 4] == bytes(4), "window", "object field")
        rel = struct.unpack_from("<i", target, offset)[0]
        rows.append({"offset": offset, "kind": kind, "width": 4, "addend": -4, "binding": binding,
                     "target_va": "%#x" % (start + offset + 4 + rel)})
    metrics = compare(body, target, rows)
    require(metrics["relocation_qualified"] and metrics["equal_non_relocation_bytes"] == 3905, "window", "comparison")
    doc = {"target_sha256": SHA256, "start": start, "end": end, "source_offset": 0,
           "source_body_sha256": sha(body), "target_body_sha256": sha(target), "relocations": rows,
           "comparison": metrics}
    return "\n".join(shifted["body"]) + "\n", json.dumps(doc, indent=1) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rebuild", action="store_true", help="recompile the shifted body with rustc +1.95.0")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    image = load_image()
    require(sha(image.blob) == SHA256, "pins", "target digest")
    if args.rebuild:
        fresh = json.dumps(rebuild(), indent=1) + "\n"
        if args.write:
            REBUILD.write_text(fresh, encoding="utf-8")
        else:
            require(REBUILD.read_text(encoding="utf-8") == fresh, "rebuild", "rebuild.json differs from the fresh build")
        print("rebuild: rustc 1.95.0 shifted timed body reproduced, sha256 %s" % json.loads(fresh)["shifted"]["sha256"])
    rebuilt = json.loads(REBUILD.read_text(encoding="utf-8"))
    for path, text in zip((HEXFILE, WINDOW), window_texts(image, rebuilt)):
        if args.write:
            path.write_text(text, encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == text, "window", path.name + " differs from the regenerated text")
    record = {"target_sha256": SHA256, "capstone": capstone.__version__, "shift": "%#x" % SHIFT,
              "pins": {str(p.relative_to(ROOT)): d for p, d in PINS.items()},
              "rebuild_sha256": sha(REBUILD.read_bytes())}
    record.update(analyse(View(image), rebuilt))
    record["controls"] = run_controls(image, rebuilt)
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text, encoding="utf-8")
    elif RECORDS.read_text(encoding="utf-8") != text:
        raise SystemExit("records.json differs from the regenerated record")
    body = record["rust_timed_body"]
    print("ok: " + "; ".join("%s %d/%d identical, %d calls (%d equal-size), %d shifted" % (
        role, p["identical_instructions"], p["instructions"], len(p["calls"]), p["calls_equal_fde_size"],
        len(p["shifted_operands"])) for role, p in record["pairs"].items())
        + "; rust body %d/%d non-field bytes equal (unshifted control %d differ); controls %d/%d" % (
        body["non_field_bytes"] - body["shifted_build_differences"], body["non_field_bytes"],
        body["unshifted_control_differences"], len(record["controls"]), len(controls(image))))


if __name__ == "__main__":
    main()
