"""Static node #115 comparison of the secondary-first TWAP removal pair."""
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
PREFIX = "node115-i3915-twap-take-"
BASE = ROOT / "research/work-items/RE-006-i3915-cancel-selector"
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEARCH = 0x57f4ac0
MEMCMP = 0x64dfb50
FREE = 0x64df4a0
DROP = 0x5248950
CASES = {
    # secondary, order removal, user removal, finish callers, secondary inner removal
    0x5a10250: (0x5a11b80, 0x4ddfa30, 0x4dddf70, [0x5a17dd0, 0x5a18190], 0x4ddbc50),
    0x5a10560: (0x5a11970, 0x4dde450, 0x4ddfdc0, [0x5a18550, 0x5a18840], 0x4ddcd70),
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
    frame = data[pc-8:pc+72]
    require(struct.unpack_from("<IIII", frame) == (76, pc-4, 0, 779), "unlinked FDE")
    return data[:24], frame


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE / "take.rs", tmp / "take.rs")
        subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "--crate-type", "rlib",
                        "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pie", "-Csave-temps",
                        "-Cllvm-args=-inline-threshold=190", "take.rs"], cwd=tmp, check=True)
        found = {}
        for p in tmp.glob("*.rcgu.o"):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                index = sym["st_shndx"]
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
                if sym.name == "take":
                    require(sec.name == ".text.take", "take section")
                    frames = unwind(elf, index)
        raw, rows = found["take"]
        return raw, rows, frames, [found[r[3]] for r in rows if r[1] == 4]


def place(raw, rows, start, spec):
    require(len(raw) == ({SEARCH: 455, DROP: 139}.get(start, 779)) and len(rows) == len(spec), "extent")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4), "operand")
        if typ == 9:
            require(label == fragment and raw[i-2:i] in (b"\x8b\x35", b"\xff\x15"), "GOT")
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
    raw, rows, (cie, frame), helpers = obj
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
    slot, = [r for r in dyn.iter_relocations() if r["r_offset"] == MEMCMP]
    require(slot["r_info_type"] == 6 and
            elf.get_section(dyn["sh_link"]).get_symbol(slot["r_info_sym"]).name == "memcmp", "GLOB_DAT")
    read(MEMCMP, 8, ".got")
    free, = [r for r in dyn.iter_relocations() if r["r_offset"] == FREE]
    require(free["r_info_type"] == 8 and free["r_addend"] == 0x635de30, "sdallocx slot")
    read(FREE, 8, ".got")
    search_spec = [(i, 9, "memcmp", MEMCMP) for i in (68, 224, 266, 365, 408)]
    require(place(*helpers[1], SEARCH, search_spec) == body(SEARCH), "deque helper")
    require(place(*helpers[4], DROP, [(119, 4, "dying", 0x51e78c0)]) == body(DROP), "tree drop")
    print("confirmed helpers", hex(SEARCH), "455 and", hex(DROP), "139")
    report = dict(target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[],
                  fields=rows, cie=cie.hex(), fde=frame.hex(), unplaced=sha(raw),
                  helpers=[dict(length=len(b), sha256=sha(b), fields=r) for b, r in helpers])
    offsets = (66, 211, 369, 432, 697, 755, 770)
    outside = [i for i in range(779) if not any(o <= i < o+4 for o in offsets)]
    matches = []
    for start, fde in fdes.items():
        if fde["end"]-start == 779:
            candidate = body(start)
            if all(raw[i] == candidate[i] for i in outside):
                matches.append(start)
    require(set(matches) == set(CASES), "twin census")
    bodies = b""
    for a, (secondary, remove, prune, callers, inner) in CASES.items():
        f = fdes[a]
        ref = body(a)
        require(len(ref) == 779 and f["lsda"] is None, "FDE")
        sites = []
        for owner in callers:
            site = owner + (0x4d if a == 0x5a10250 else 0x48)
            require(edge(owner, site) == a, "finish")
            sites.append([owner, site, read(site-6, 24).hex()])
        require(edge(secondary, secondary+0x6a) == edge(secondary, secondary+0xc9) == inner,
                "secondary branches")
        require(edge(prune, prune+0xba) == SEARCH and edge(remove, remove+0x2e6) == 0x51e78c0,
                "shared search and destruction")
        dests = [secondary, SEARCH, remove, prune, DROP]
        require([len(body(d)) for d in dests] == [522, 455, 907, 579, 139], "helper bounds")
        spec = [(66, 4, "secondary", secondary), (211, 9, "memcmp", MEMCMP),
                (369, 4, "16binary_search_by17h", SEARCH), (432, 4, "6remove17h", remove),
                (697, 4, "6remove17h", prune), (755, 9, "_rjem_sdallocx", FREE),
                (770, 4, "BTreeMap", DROP)]
        require(rows[3][3] != rows[4][3] and len(helpers[2][0]) > len(helpers[3][0]), "distinct removals")
        result = place(raw, rows, a, spec)
        require(result == ref, "placed body")
        linked = bytearray(frame)
        struct.pack_into("<Ii", linked, 4, f["fde"]+4-f["cie"], a-f["fde"]-8)
        require(cie == read(f["cie"], 24, ".eh_frame")
                and linked == read(f["fde"], 80, ".eh_frame"), "unwind")
        for i in range(len(ref)):
            bad = bytearray(ref)
            bad[i] ^= 1
            require(result != bad, "mutated byte")
        for i, (_, _, _, dest) in enumerate(spec):
            other = CASES[next(b for b in CASES if b != a)]
            wrong = spec.copy()
            wrong[i] = (*spec[i][:3], {0: other[0], 3: other[1], 4: other[2]}.get(i, dest+8))
            require(place(raw, rows, a, wrong) != ref, "wrong destination")
        for b, r in [(raw[:-1], rows), (raw, rows[:2]), (raw, [(66, 9, -4, "secondary"), *rows[1:]]),
                     (raw, [(66, 4, 0, "secondary"), *rows[1:]])]:
            try:
                place(b, r, a, spec)
            except ValueError:
                continue
            raise ValueError("accepted damaged input")
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print(hex(a), hex(f["end"]), "raw", 779-len(diff), "placed 779 controls 790",
              "FDE", hex(f["fde"]), "CIE", hex(f["cie"]), "helpers", [hex(v) for v in dests], sha(ref))
        report["comparisons"].append(dict(frame=f, placed_fde=linked.hex(), differences=diff,
             placements=spec, callers=sites, inner=inner, helper_hashes=[sha(body(d)) for d in dests]))
        report["windows"].append(dict(id=PREFIX+f"{a:x}", target="node115", component="orderbook",
            label=f"TWAP secondary-first take (0x{a:x})", start=a, end=f["end"],
            target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and Rust 1.95.0 STT_FUNC, seven placed RELAs checked against #115 calls, helpers and GOT",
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
        sys.path.insert(0, str(BASE.parent / "RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PACKET, PREFIX
        register.PINNED = (*files, "README.md", "take.rs", "verify.py")
        register.main()


if __name__ == "__main__":
    run()
