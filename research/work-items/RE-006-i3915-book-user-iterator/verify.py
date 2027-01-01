"""Static node #115 comparison of the user-to-primary-ID iterator pair."""
import argparse
import hashlib
import io
import json
import os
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
PREFIX = "node115-i3915-book-user-iterator-"
BASE = ROOT / "research/work-items/RE-006-i3915-cancel-selector"
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SEARCH = 0x57f7bd0
MEMCMP = 0x64dfb50
CASES = {
    0x58ef290: (0x5913270, 0x5346be0, [(0x5acf660, 0x5acf777)]),
    0x58ef4f0: (0x59130b0, 0x5346fe0, [(0x5594f60, 0x55963e6), (0x55988f0, 0x5599d5f)]),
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
    require(struct.unpack_from("<IIII", frame) == (76, pc-4, 0, 601), "unlinked FDE")
    return data[:24], frame


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(BASE / name, tmp / name)
        shutil.copyfile(HERE / "state.rs", tmp / "state.rs")
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked",
                        "--release", "--lib", "--target-dir", "target", "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=tmp, check=True,
                       env=dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=225"))
        found = {}
        for p in (tmp/"target/release/deps").glob("state-*.state.*.rcgu.o"):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                name = sym.name
                if name != "pending" and "16binary_search_by17h" not in name and not (
                        "BTreeSet" in name and "9from_iter17h" in name):
                    continue
                index = sym["st_shndx"]
                sec = elf.get_section(index)
                require(name not in found and sec.name == ".text."+name and not sym["st_value"]
                        and sym["st_size"] == sec.data_size, "STT_FUNC")
                rel = elf.get_section_by_name(".rela"+sec.name)
                require(rel["sh_info"] == index, "RELA section")
                rows = []
                for r in rel.iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
                found[name] = (sec.data(), rows)
                if name == "pending":
                    frames = unwind(elf, index)
        raw, rows = found["pending"]
        return raw, rows, frames, found[rows[1][3]], found[rows[2][3]]


def place(raw, rows, start, spec):
    require(len(raw) == (455 if start == SEARCH else 601) and len(rows) == len(spec), "extent")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4), "operand")
        if typ == 9:
            require(label == "memcmp" and raw[i-2:i] in (b"\x8b\x35", b"\xff\x15"), "GOT")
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
    raw, rows, (cie, frame), (search, links), (collector, more) = obj
    require("BTreeSet" in rows[2][3] and len(collector) == 355, "collector")
    print("two stable builds", len(raw), sha(raw), "collector", len(collector), "vs 489")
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
    spec = [(i, 9, "memcmp", MEMCMP) for i in (68, 224, 266, 365, 408)]
    require(place(search, links, SEARCH, spec) == body(SEARCH), "deque helper")
    print("deque", hex(SEARCH), "455 placed, five memcmp GOT references")
    report = dict(target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[],
                  fields=rows, cie=cie.hex(), fde=frame.hex(), unplaced=sha(raw),
                  deque=dict(start=SEARCH, fields=links, raw=search.hex(), target=sha(body(SEARCH))),
                  collector=dict(raw=collector.hex(), fields=more))
    require(edge(0x58f40f0, 0x58f420e) == SEARCH, "independent deque edge")
    # Exhaustive scan of equal-length FDEs. The other pair is outside this lane.
    matches = {}
    offsets = (93, 263, 466)
    outside = [i for i in range(601) if not any(o <= i < o+4 for o in offsets)]
    for start, fde in fdes.items():
        if fde["end"]-start != 601:
            continue
        candidate = body(start)
        if all(candidate[i] == raw[i] for i in outside):
            matches[start] = [start+off+4+struct.unpack_from("<i", candidate, off)[0]
                              for off in offsets]
    peer = [MEMCMP, 0x24c6ea0, 0x22bb2f0]
    require(matches == {0x23e0a30: peer, 0x23e0c90: peer,
                        **{a: [MEMCMP, SEARCH, v[1]] for a, v in CASES.items()}}, "twin census")
    report["same_shape"] = matches
    print("601-byte FDE shapes", *(hex(k) for k in sorted(matches)))
    bodies = b""
    for a, (selector, target, callers) in CASES.items():
        f = fdes[a]
        ref = body(a)
        require(len(ref) == 601 and f["lsda"] is None, "FDE")
        require(edge(selector, selector+0xbd) == target and len(body(target)) == 489
                and edge(target, target+0x42) == 0x5b84420, "primary collector")
        sites = []
        for owner, site in callers:
            require(edge(owner, site) == a, "caller")
            if a == 0x58ef4f0:
                require(read(site+5, 4) == b"\x83\xbc\x24"+bytes([0x50 if site == 0x55963e6 else 0xf0])
                        and read(site+12, 2) == b"\x02\x74", "miss check")
            sites.append([owner, site, read(site-6, 24).hex()])
        spec = [(93, 9, "memcmp", MEMCMP), (263, 4, "16binary_search_by17h", SEARCH),
                (466, 4, "9from_iter17h", target)]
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
            other = 0x5346fe0 if target == 0x5346be0 else 0x5346be0
            wrong = spec.copy()
            wrong[i] = (*spec[i][:3], dest+8 if i != 2 else other)
            require(place(raw, rows, a, wrong) != ref, "wrong destination")
        for b, r in [(raw[:-1], rows), (raw, rows[:2]), (raw, [(93, 4, -4, "memcmp"), *rows[1:]]),
                     (raw, [(93, 9, 0, "memcmp"), *rows[1:]])]:
            try:
                place(b, r, a, spec)
            except ValueError:
                continue
            raise ValueError("accepted damaged input")
        diff = [(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print(hex(a), hex(f["end"]), "raw", 601-len(diff), "placed 601 controls 608",
              "FDE", hex(f["fde"]), "CIE", hex(f["cie"]), "collector", hex(target), sha(ref))
        report["comparisons"].append(dict(frame=f, placed_fde=linked.hex(), differences=diff,
             placements=spec, callers=sites, selector=selector, collector_sha256=sha(body(target))))
        report["windows"].append(dict(id=PREFIX+f"{a:x}", target="node115", component="orderbook",
            label=f"Book user primary ID iterator (0x{a:x})", start=a, end=f["end"],
            target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and Rust 1.95.0 STT_FUNC, placements from memcmp GLOB_DAT, deque rebuild and cancellation selectors",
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
        register.PINNED = (*files, "README.md", "state.rs", "verify.py")
        register.main()


if __name__ == "__main__":
    run()
