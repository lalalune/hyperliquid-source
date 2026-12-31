"""Static node #115 comparison of the occupied-entry secondary TWAP removal pair."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKET = "research/work-items/" + HERE.name
PREFIX = "node115-i3915-twap-secondary-"
MAP = ROOT / "research/work-items/RE-006-node115-priority-range/crate/mymap.rs"
MAP_SHA = "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FREE = 0x64df4a0
NEXT = 0x51e11e0
MSG = 0x9171a2
EXPECT = 0x64df770
CASES = {
    # take, entry, remove order, remove occupied pair
    0x5a11970: (0x5a10560, 0x4dc6530, 0x4ddcd70, 0x4da8570),
    0x5a11b80: (0x5a10250, 0x4dca730, 0x4ddbc50, 0x4da8440),
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unwind(elf, index):
    sec = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.eh_frame")
    syms = elf.get_section(rel["sh_link"])
    pc, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 2
           and r["r_addend"] == 0 and syms.get_symbol(r["r_info_sym"])["st_shndx"] == index
           and syms.get_symbol(r["r_info_sym"])["st_value"] == 0]
    data = sec.data()
    frame = data[pc-8:pc+56]
    require(struct.unpack_from("<IIII", frame) == (60, pc-4, 0, 522), "unlinked FDE")
    return data[:24], frame


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        require(sha(MAP.read_bytes()) == MAP_SHA, "L1Map source")
        shutil.copyfile(MAP, tmp / "mymap.rs")
        shutil.copyfile(HERE / "secondary.rs", tmp / "secondary.rs")
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--crate-type", "rlib",
                        "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pie", "-Csave-temps",
                        "-Cllvm-args=-inline-threshold=250", "secondary.rs"], cwd=tmp, check=True)
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--test", "secondary.rs",
                        "-o", "tests"], cwd=tmp, check=True)
        subprocess.run(["./tests", "--test-threads=1"], cwd=tmp, check=True)
        found = {}
        objects = {}
        candidates = []
        for p in tmp.glob("*.rcgu.o"):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                index = sym["st_shndx"]
                if isinstance(index, int) and sym.name.startswith("anon."):
                    objects[sym.name] = (elf, elf.get_section(index))
                if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int):
                    continue
                sec = elf.get_section(index)
                rel = elf.get_section_by_name(".rela"+sec.name)
                if rel is None:
                    continue
                require(rel["sh_info"] == index, "RELA section")
                rows = []
                for r in rel.iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "STT_FUNC")
                found[sym.name] = found[sec.name] = (sec.data(), rows)
                if "9secondary17h" in sym.name:
                    require(sec.name == ".text."+sym.name, "secondary section")
                    candidates.append((sym.name, unwind(elf, index)))
        (name, frames), = candidates
        raw, rows = found[name]
        require(len(rows) == 12 and rows[6][3] == rows[9][3], "panic literals")
        require(objects[rows[6][3]][1].data() == b"Out of bounds access", "source literal")
        for i, line, col in [(7, 160, 64), (10, 153, 56)]:
            elf, sec = objects[rows[i][3]]
            require(sec.data() == struct.pack("<QQII", 0, 8, line, col), "source Location")
            rel = elf.get_section_by_name(".rela"+sec.name)
            r, = rel.iter_relocations()
            sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0)
                    and elf.get_section(sym["st_shndx"]).data().startswith(b"mymap.rs"), "source path")
        parent, links = found["take"]
        require(links[0][3] == ".text."+name, "joint call")
        return (raw, rows, frames, [found[r[3]] for r in rows if r[1] == 4],
                parent, links, [found[links[i][3]] for i in (2, 3, 4, 6)])


def place(raw, rows, start, spec):
    require(len(raw) == 522 and len(rows) == len(spec), "extent")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4), "operand")
        if typ == 9:
            require(fragment in label and raw[i-2:i] == b"\xff\x15", "GOT")
        elif typ == 2:
            require(label.startswith("anon.") and raw[i-3:i] == (b"\x48\x8d\x3d" if fragment == "message"
                    else b"\x48\x8d\x15"), "data")
        else:
            require(typ == 4 and fragment in label and raw[i-1] == 232, "direct")
        struct.pack_into("<i", linked, i, dest+add-start-i)
    return bytes(linked)


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "digest")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    obj = build()
    require(obj == build(), "two builds")
    raw, rows, (cie, frame), helpers, parent, links, live = obj
    print("two stable builds", len(raw), sha(raw))
    elf = ELFFile(io.BytesIO(data))
    fdes = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(a, n, section=".text"):
        s = elf.get_section_by_name(section)
        i = a-s["sh_addr"]
        require(0 <= i and i+n <= s["sh_size"], "section")
        pos = s["sh_offset"]+i
        return data[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    def edge(parent, site):
        instructions = {a: (n, m, arg) for a, n, m, arg in cs.disasm_lite(body(parent), parent)}
        n, m, arg = instructions[site]
        require(n == 5 and m == "call", "direct edge")
        return int(arg, 16)

    dyn = elf.get_section_by_name(".rela.dyn")
    requested = {FREE: 0x635de30, EXPECT: 0x1680bd0, 0x649cc08: 0x4402cd, 0x649cbf0: 0x4402cd}
    actual = {r["r_offset"]: r["r_addend"] for r in dyn.iter_relocations()
              if r["r_info_type"] == 8 and r["r_offset"] in requested}
    require(actual == requested, "dynamic bindings")
    for slot in (FREE, EXPECT):
        read(slot, 8, ".got")
    require(read(MSG, 20, ".rodata") == b"Out of bounds access", "message")
    require(read(0x4402cd, 24, ".rodata") == b"base/src/l1_map/entry.rs", "target path")
    for va, line, col in [(0x649cc08, 64, 17), (0x649cbf0, 60, 13)]:
        require(read(va+8, 16, ".data.rel.ro") == struct.pack("<QII", 24, line, col), "location")
    print("helper sizes", [len(b) for b, _ in helpers], "vs 984 831 831 302 938")
    print("Locations differ: mymap.rs 160/64,153/56 -> base/src/l1_map/entry.rs 64/17,60/13")
    previous = ROOT / "research/work-items/RE-006-i3915-twap-take"
    require(parent == (previous / "unplaced.bin").read_bytes(), "unplaced parent")
    prior = json.loads((previous / "windows.json").read_bytes())
    require(prior["target"]["sha256"] == SHA, "parent artifact")
    report = dict(parent_fields=links, live_helpers=[dict(unplaced=b.hex(), fields=r) for b, r in live],
                  target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[],
                  fields=rows, map_sha256=MAP_SHA, dynamic=actual, cie=cie.hex(), fde=frame.hex(), unplaced=sha(raw),
                  helpers=[dict(length=len(b), sha256=sha(b), fields=r, unplaced=b.hex()) for b, r in helpers])
    offsets = (34, 107, 202, 297, 337, 455, 475, 482, 493, 500, 507, 518)
    outside = [i for i in range(522) if not any(o <= i < o+4 for o in offsets)]
    matches = []
    for start, fde in fdes.items():
        if fde["end"]-start == 522:
            candidate = body(start)
            if all(raw[i] == candidate[i] for i in outside):
                matches.append(start)
    require(set(matches) == set(CASES), "twin census")
    bodies = b""
    for a, (caller, entry, remove, prune) in CASES.items():
        f = fdes[a]
        ref = body(a)
        require(len(ref) == 522 and f["lsda"] is None, "FDE")
        require(edge(caller, caller+0x41) == a, "take")
        prior_case, = [v for v in prior["comparisons"] if v["frame"]["start"] == caller]
        projected = bytearray(parent)
        for (i, kind, add, label), (off, typ, frag, dest) in zip(links, prior_case["placements"], strict=True):
            require((i, kind, add) == (off, typ, -4) and frag in label and
                    parent[i:i+4] == bytes(4), "parent RELA")
            struct.pack_into("<i", projected, i, dest+add-caller-i)
        require(projected == body(caller), "joint take")
        print("joint take", hex(caller), "779 placed, secondary", hex(a))
        require(edge(entry, entry+0xf4) == 0x57f4ac0 and edge(prune, prune+0xc5) == 0x580c610
                and edge(remove, remove+0x2a6) == NEXT, "shared helper edges")
        dests = [entry, remove, prune, NEXT]
        require([len(body(d)) for d in dests] == [984, 831, 302, 938], "helper bounds")
        residuals = []
        targets = dests + [prior_case["placements"][i][3] for i in (2, 3, 4, 6)]
        for d, (b, fields) in zip(targets, [helpers[i] for i in (0, 1, 3, 4)] + live, strict=True):
            dst = body(d)
            active = set()
            for pos, typ, add, sym in fields:
                require(typ in (2, 4, 9) and add == -4 and b[pos:pos+4] == bytes(4), "helper RELA")
                active.update(range(pos, pos+4))
            delta = None
            if len(b) == len(dst):
                delta = [i for i in range(len(b)) if b[i] != dst[i] and i not in active]
            print("unplaced helper", hex(d), len(b), len(dst), "non-field delta",
                  len(delta) if delta is not None else "unequal extents")
            residuals.append(delta)
        require(residuals[:3] == [[], [], []] and len(residuals[3]) == 770, "helper comparison")
        require(residuals[4:] == [[], [], None, []], "live helpers")
        spec = [(34, 4, "5entry17h", entry), (107, 4, "6remove17h", remove),
                (202, 4, "6remove17h", remove), (297, 4, "12remove_entry17h", prune),
                (337, 9, "_rjem_sdallocx", FREE), (455, 4, "10dying_next17h", NEXT),
                (475, 2, "message", MSG), (482, 2, "get_mut", 0x649cc08),
                (493, 9, "expect_failed", EXPECT), (500, 2, "message", MSG),
                (507, 2, "get", 0x649cbf0), (518, 9, "expect_failed", EXPECT)]
        require(rows[1][3] == rows[2][3], "same removal")
        result = place(raw, rows, a, spec)
        require(result == ref, "placed body")
        linked = bytearray(frame)
        struct.pack_into("<Ii", linked, 4, f["fde"]+4-f["cie"], a-f["fde"]-8)
        require(cie == read(f["cie"], 24, ".eh_frame")
                and linked == read(f["fde"], 64, ".eh_frame"), "unwind")
        for i in range(len(ref)):
            bad = bytearray(ref)
            bad[i] ^= 1
            require(result != bad, "mutated byte")
        for i, (_, _, _, dest) in enumerate(spec):
            other = CASES[next(b for b in CASES if b != a)]
            wrong = spec.copy()
            wrong[i] = (*spec[i][:3], {0: other[1], 1: other[2], 2: other[2], 3: other[3], 7: 0x649cbf0, 10: 0x649cc08}.get(i, dest+8))
            require(place(raw, rows, a, wrong) != ref, "wrong destination")
        for b, r in [(raw[:-1], rows), (raw, rows[:2]), (raw, [(34, 9, -4, rows[0][3]), *rows[1:]]),
                     (raw, [(34, 4, 0, rows[0][3]), *rows[1:]])]:
            try:
                place(b, r, a, spec)
            except ValueError:
                continue
            raise ValueError("accepted damaged input")
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print(hex(a), hex(f["end"]), "raw", 522-len(diff), "placed 522 controls 538",
              "FDE", hex(f["fde"]), "CIE", hex(f["cie"]), "helpers", [hex(v) for v in dests], sha(ref))
        report["comparisons"].append(dict(frame=f, placed_fde=linked.hex(), differences=diff,
             placements=spec, caller=caller, site=read(caller+0x3b, 24).hex(), helper_differences=residuals, helper_hashes=[sha(body(d)) for d in targets]))
        report["windows"].append(dict(id=PREFIX+f"{a:x}", target="node115", component="orderbook",
            label=f"TWAP secondary occupied entry removal (0x{a:x})", start=a, end=f["end"],
            target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and Rust 1.95.0 STT_FUNC, 12 placed RELAs using #115 call, GOT and panic data addresses. Location contents differ",
            source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=len(bodies),
                        body_sha256=sha(result)), evidence=PACKET+"/README.md", relocations=None))
        bodies += result
    files = {"windows.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(),
             "bodies.bin": bodies, "unplaced.bin": raw}
    for name, value in files.items():
        if args.write:
            (HERE/name).write_bytes(value)
        require((HERE/name).read_bytes() == value, name)
    if args.register:
        require(HERE == ROOT/PACKET, "packet location")
        sys.path.insert(0, str(HERE.parent / "RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PACKET, PREFIX
        register.PINNED = (*files, "README.md", "secondary.rs", "verify.py")
        register.main()


if __name__ == "__main__":
    run()
