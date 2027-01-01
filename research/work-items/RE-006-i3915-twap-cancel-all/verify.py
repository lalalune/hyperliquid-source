"""Static node #115 comparison of the four TWAP cancel-all functions."""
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
PREFIX = "node115-i3915-twap-cancel-all-"
BASE = ROOT / "research/work-items/RE-006-node115-priority-range"
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FREE = 0x64df4a0
MAP = "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
CASES = {
    # collector, finish, caller, site, journal flush
    0x5a10db0: (0x5b798d0, 0x5a17dd0, 0x54db480, 0x54db5cc, 0x593a7a0),
    0x5a110a0: (0x5b798d0, 0x5a18190, 0x54db710, 0x54db85c, 0x593b2f0),
    0x5a11390: (0x5b86af0, 0x5a18550, 0x54db480, 0x54db63a, 0x593cad0),
    0x5a11680: (0x5b86af0, 0x5a18840, 0x54db710, 0x54db8ca, 0x593be40),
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
    at = pc - 8
    frame = data[at:at+84]
    size, distance, initial, length = struct.unpack_from("<IIII", frame)
    require((size, initial, length) == (80, 0, 750) and frame[82:] == bytes(2), "compiler frame")
    c = at+4-distance
    labels = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in rel.iter_relocations()
              if r["r_info_type"] == 2 and r["r_addend"] == 0}
    require(labels[c+19].name == "DW.ref.rust_eh_personality", "personality")
    ls = elf.get_section(labels[pc+9]["st_shndx"])
    require(ls.name == ".gcc_except_table.pending", "LSDA section")
    return data[c:c+32], frame, ls.data()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE / "cancel.rs", tmp / "cancel.rs")
        source = (BASE/"crate/mymap.rs").read_bytes()
        require(sha(source) == MAP, "map source")
        (tmp/"mymap.rs").write_bytes(source)
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--test", "cancel.rs",
                        "-o", "tests"], cwd=tmp, check=True)
        tests = subprocess.check_output([str(tmp/"tests"), "--test-threads=1"], cwd=tmp, text=True)
        require("5 passed" in tests, "tests")
        print("tests", [t for t in tests.splitlines() if t.startswith("test tests::")])
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--crate-type", "rlib",
                        "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pic", "-Csave-temps",
                        "-Cllvm-args=-inline-threshold=250", "cancel.rs"], cwd=tmp, check=True)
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
                    require(sec.name == ".text.pending", "cancel section")
                    frames = unwind(elf, index)
        raw, rows = found["pending"]
        return raw, rows, frames, [found[r[3]] for r in rows if r[1] == 4 and r[3] != "_Unwind_Resume"]


def place(raw, rows, start, spec):
    require(len(raw) == 750 and len(rows) == len(spec), "extent")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4), "operand")
        if typ == 9:
            require(fragment in label and raw[i-2:i] == b"\xff\x15", "GOT")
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
    raw, rows, (cie, frame, lsda), helpers = obj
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
    free, = [r for r in dyn.iter_relocations() if r["r_offset"] == FREE]
    require(free["r_info_type"] == 8 and free["r_addend"] == 0x635de30, "sdallocx slot")
    read(FREE, 8, ".got")
    relatives = {r["r_offset"]: r["r_addend"] for r in dyn.iter_relocations() if r["r_info_type"] == 8}
    require(relatives[0x64efa28] == 0x5cad7b0, "personality")
    plt = elf.get_section_by_name(".rela.plt")
    stub = read(0x63f0a50, 6, ".plt")
    address = 0x63f0a56+struct.unpack("<i",stub[2:])[0]
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == address]
    require(stub[:2] == bytes.fromhex("ff25") and jump["r_info_type"] == 7 and
            elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume", "PLT")
    report = dict(target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[],
                  fields=rows, cie=cie.hex(), fde=frame.hex(), lsda=lsda.hex(), unplaced=sha(raw),
                  helpers=[dict(length=len(b), sha256=sha(b), fields=r) for b, r in helpers])
    outside = [i for i in range(750) if not any(o <= i < o+4 for o, *_ in rows)]
    matches = []
    for start, fde in fdes.items():
        if fde["end"]-start == 750:
            candidate = body(start)
            if all(raw[i] == candidate[i] for i in outside):
                matches.append(start)
    require(set(matches) == set(CASES) and len(outside) == 730, "twin census")
    bodies = b""
    for a, (collector, finish, owner, site, flush) in CASES.items():
        f = fdes[a]
        ref = body(a)
        require(len(ref) == 750 and f["lsda"] is not None, "FDE")
        require(edge(owner, site) == a, "incoming")
        perp = collector == 0x5b798d0
        take = 0x5a10250 if perp else 0x5a10560
        require(edge(finish, finish+(0x4d if perp else 0x48)) == take, "take")
        require(edge(owner, site+(0x22 if perp else 0x21)) == flush, "journal flush")
        nxt = 0x5ab8240 if perp else 0x5ab8bd0
        require(edge(collector, collector+0x1c) == nxt and
                edge(collector, collector+0x30) == 0x5ab9560, "chain iterator")
        spec = [(0x210, 4, "SpecFromIterNested", collector),
                (0x287, 4, "6finish17h", finish), (0x2a9, 9, "_rjem_sdallocx", FREE),
                (0x2e2, 9, "_rjem_sdallocx", FREE), (0x2ea, 4, "_Unwind_Resume", 0x63f0a50)]
        result = place(raw, rows, a, spec)
        require(result == ref, "placed body")
        checks = []
        direct = [dest for _, kind, _, dest in spec if kind == 4][:-1]
        for dest, (b, fields) in zip(direct, helpers, strict=True):
            target = body(dest)
            delta = None
            if len(target) == len(b):
                require(all(r[1] in (2,4,9) for r in fields), "helper RELA widths")
                delta = sum(x != y for i,(x,y) in enumerate(zip(target,b))
                            if not any(o <= i < o+4 for o,*_ in fields))
            checks.append(dict(start=dest, target_length=len(target), target_sha256=sha(target),
                               source_length=len(b), non_field_delta=delta))
        require([r["non_field_delta"] for r in checks] == [97, None], "helper comparisons")
        linked = bytearray(frame)
        struct.pack_into("<IIi", linked, 0, 80, f["fde"]+4-f["cie"], a-f["fde"]-8)
        struct.pack_into("<i", linked, 17, f["lsda"]-f["fde"]-17)
        placed_cie = bytearray(cie)
        struct.pack_into("<i", placed_cie, 19, 0x64efa28-f["cie"]-19)
        require(placed_cie == read(f["cie"], 32, ".eh_frame")
                and linked[:84] == read(f["fde"], 84, ".eh_frame")
                and lsda == read(f["lsda"],len(lsda),".gcc_except_table"), "unwind")
        for i in range(len(ref)):
            bad = bytearray(ref)
            bad[i] ^= 1
            require(result != bad, "mutated byte")
        for i, (_, _, _, dest) in enumerate(spec):
            wrong = spec.copy()
            other = CASES[0x5a11390 if collector == 0x5b798d0 else 0x5a10db0]
            wrong[i] = (*spec[i][:3], {0: other[0], 1: other[1]}.get(i, dest+8))
            require(place(raw, rows, a, wrong) != ref, "wrong destination")
        for b, r in [(raw[:-1], rows), (raw, rows[:2]), (raw, [(0x210, 9, -4, rows[0][3]), *rows[1:]]),
                     (raw, [(0x210, 4, 0, rows[0][3]), *rows[1:]])]:
            try:
                place(b, r, a, spec)
            except ValueError:
                continue
            raise ValueError("accepted damaged input")
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print(hex(a), hex(f["end"]), "raw", 750-len(diff), "placed 750 controls 759",
              "FDE", hex(f["fde"]), "CIE", hex(f["cie"]), "LSDA", hex(f["lsda"]), sha(ref))
        report["comparisons"].append(dict(frame=f, placed_fde=linked[:84].hex(), placed_cie=placed_cie.hex(),
            differences=diff, placements=spec, caller=[owner,site,read(site-6,24).hex()],
            helpers=checks, finish_take=take, flush=flush, chain_next=nxt))
        report["windows"].append(dict(id=PREFIX+f"{a:x}", target="node115", component="orderbook",
            label=f"TWAP cancel all (0x{a:x})", start=a, end=f["end"],
            target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and Rust 1.95.0 STT_FUNC, 5 placed RELAs checked against #115 calls, helpers and GOT",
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
        register.PINNED = (*files, "README.md", "cancel.rs", "verify.py")
        register.main()


if __name__ == "__main__":
    run()
