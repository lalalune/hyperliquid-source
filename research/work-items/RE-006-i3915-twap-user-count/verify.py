"""Static node #115 comparison of the four TWAP per-user count functions."""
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
PREFIX = "node115-i3915-twap-user-count-"
BASE = ROOT / "research/work-items/RE-006-node115-priority-range"
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEARCH = 0x57f4ac0
MEMCMP = 0x64dfb50
MAP = "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
CASES = {
    0x5a1d230: [(0x560f890,0x560f9df), (0x57c9f60,0x57ca358), (0x57ca550,0x57ca7e4),
                (0x57caa40,0x57cacd4), (0x57caf30,0x57cb328)],
    0x5a1d500: [(0x560f890,0x560f95e), (0x57c9f60,0x57ca3a8), (0x57ca550,0x57ca825),
                (0x57caa40,0x57cad15), (0x57caf30,0x57cb378)],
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
    require(struct.unpack_from("<IIII", frame) == (76, pc-4, 0, 713), "unlinked FDE")
    return data[:24], frame


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE / "count.rs", tmp / "count.rs")
        source = (BASE/"crate/mymap.rs").read_bytes()
        require(sha(source) == MAP, "map source")
        (tmp/"mymap.rs").write_bytes(source)
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--test", "count.rs",
                        "-o", "tests"], cwd=tmp, check=True)
        tests = subprocess.check_output([str(tmp/"tests"), "--test-threads=1"], cwd=tmp, text=True)
        require("5 passed" in tests, "tests")
        print("tests", [t for t in tests.splitlines() if t.startswith("test tests::")])
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--crate-type", "rlib",
                        "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pic", "-Csave-temps",
                        "-Cllvm-args=-inline-threshold=250", "count.rs"], cwd=tmp, check=True)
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
                require(rel is None or rel["sh_info"] == index, "RELA section")
                rows = []
                for r in (rel.iter_relocations() if rel is not None else ()):
                    ref = table.get_symbol(r["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "STT_FUNC")
                found[sym.name] = found[sec.name] = (sec.data(), rows)
                if sym.name == "pending":
                    require(sec.name == ".text.pending", "count section")
                    frames = unwind(elf, index)
        raw, rows = found["pending"]
        return raw, rows, frames, [found[r[3]] for r in rows if r[1] == 4 and r[3] != "_Unwind_Resume"]


def place(raw, rows, start, spec, extent=713):
    require(len(raw) == extent and len(rows) == len(spec), "extent")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4), "operand")
        if typ == 9:
            require(fragment in label and raw[i-2:i] in (b"\xff\x15", b"\x8b\x25", b"\x8b\x2d"), "GOT")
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
    report = dict(target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[],
                  fields=rows, cie=cie.hex(), fde=frame.hex(), unplaced=sha(raw),
                  helpers=[dict(length=len(b), sha256=sha(b), fields=r) for b, r in helpers])
    outside = [i for i in range(713) if not any(o <= i < o+4 for o, *_ in rows)]
    matches = []
    for start, fde in fdes.items():
        if fde["end"]-start == 713:
            candidate = body(start)
            if all(raw[i] == candidate[i] for i in outside):
                matches.append(start)
    require(set(matches) == set(CASES) and len(outside) == 697, "twin census")
    bodies = b""
    for a, incoming in CASES.items():
        f = fdes[a]
        ref = body(a)
        require(len(ref) == 713 and f["lsda"] is None, "FDE")
        for owner, site in incoming:
            require(edge(owner, site) == a, "incoming")
        spec = [(0x4e, 9, "memcmp", MEMCMP), (0x10e, 4, "16binary_search_by17h", SEARCH),
                (0x190, 9, "memcmp", MEMCMP), (0x25e, 4, "16binary_search_by17h", SEARCH)]
        require(rows[1][3] != rows[3][3], "distinct symbol names")
        for offset, reg in ((0x91, "r12"), (0x1e1, "rbp")):
            insn = next(cs.disasm_lite(ref[offset:], a+offset))
            require(insn[2:] == ("call", reg), "indirect comparator call")
        result = place(raw, rows, a, spec)
        require(result == ref, "placed body")
        checks = []
        direct = [dest for _, kind, _, dest in spec if kind == 4]
        for dest, (b, fields) in zip(direct, helpers, strict=True):
            target = body(dest)
            delta = None
            if len(target) == len(b):
                require(all(r[1] in (2,4,9) for r in fields), "helper RELA widths")
                delta = sum(x != y for i,(x,y) in enumerate(zip(target,b))
                            if not any(o <= i < o+4 for o,*_ in fields))
            checks.append(dict(start=dest, target_length=len(target), target_sha256=sha(target),
                               source_length=len(b), non_field_delta=delta))
            require(dest == SEARCH, "ring search")
            hspec = [(o, 9, "memcmp", MEMCMP) for o in (0x44, 0xe0, 0x10a, 0x16d, 0x198)]
            require(place(b, fields, dest, hspec, len(target)) == target, "helper placement")
            checks[-1]["verified_placements"] = hspec
        require([r["non_field_delta"] for r in checks] == [0, 0], "helper comparisons")
        require(frame[76:] == bytes(4), "frame padding")
        linked = bytearray(frame[:76])
        struct.pack_into("<I", linked, 0, 72)
        struct.pack_into("<Ii", linked, 4, f["fde"]+4-f["cie"], a-f["fde"]-8)
        require(cie == read(f["cie"], 24, ".eh_frame") and
                linked == read(f["fde"], 76, ".eh_frame"), "unwind")
        for i in range(len(ref)):
            bad = bytearray(ref)
            bad[i] ^= 1
            require(result != bad, "mutated byte")
        for i, (_, _, _, dest) in enumerate(spec):
            wrong = spec.copy()
            wrong[i] = (*spec[i][:3], dest+8)
            require(place(raw, rows, a, wrong) != ref, "wrong destination")
        for b, r in [(raw[:-1], rows), (raw, rows[:2]), (raw, [(0x4e, 4, -4, rows[0][3]), *rows[1:]]),
                     (raw, [(0x4e, 9, 0, rows[0][3]), *rows[1:]])]:
            try:
                place(b, r, a, spec)
            except ValueError:
                continue
            raise ValueError("accepted damaged input")
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print(hex(a), hex(f["end"]), "raw", 713-len(diff), "placed 713 controls 721",
              "FDE", hex(f["fde"]), "CIE", hex(f["cie"]), sha(ref))
        report["comparisons"].append(dict(frame=f, placed_fde=linked.hex(),
            differences=diff, placements=spec, callers=[[o,t,read(t-6,24).hex()] for o,t in incoming],
            helpers=checks))
        report["windows"].append(dict(id=PREFIX+f"{a:x}", target="node115", component="orderbook",
            label=f"TWAP per-user count (0x{a:x})", start=a, end=f["end"],
            target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and Rust 1.95.0 STT_FUNC, 4 placed RELAs checked against #115 calls, helpers and GOT",
            source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=len(bodies),
                        body_sha256=sha(result)), evidence=PACKET+"/README.md", relocations=None))
        bodies += result
    files = {"windows.json": (json.dumps(report, indent=2)+"\n").encode(),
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
        register.PINNED = (*files, "README.md", "count.rs", "verify.py")
        register.main()


if __name__ == "__main__":
    run()
