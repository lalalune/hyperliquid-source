"""Static node #115 spot cursor placement from the two spot cancellations."""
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

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = "research/work-items/" + HERE.name
sys.path.insert(0, str(ROOT / "tools"))
import byte_windows_io
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = {
    0x5af0640: ("large", 0x555f0d0, 0x5573680, 0x4648, 0x55e9dd0),
    0x5af06d0: ("medium", 0x555d440, 0x5573bb0, 0x3ad8, 0x55e9f00),
}
CUR = [(0x63, 2, ".data.rel.ro."), (0x69, 9, "option13unwrap_failed"),
       (0x78, 4, "drop_in_place"), (0x80, 4, "_Unwind_Resume"), (0x86, 9, "panic_in_cleanup")]
DROP = [(0x31, 4, "Event"), (0x5e, 9, "_rjem_sdallocx"), (0x91, 4, "Event"),
        (0xb0, 9, "_rjem_sdallocx"), (0xb8, 4, "_Unwind_Resume"), (0xbe, 9, "panic_in_cleanup")]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        p = Path(td)
        shutil.copyfile(HERE / "spot.rs", p / "spot.rs")
        cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))[:3]))
        rust = ["taskset", "-c", cpus, "rustc", "+1.95.0", "--edition=2024"]
        subprocess.run(rust + ["--test", "spot.rs", "-o", "tests"], cwd=p, check=True)
        tests = subprocess.check_output(["./tests", "--test-threads=1"], cwd=p, text=True)
        check("2 passed" in tests, "host tests")
        subprocess.run(rust + ["--crate-name", "spotref", "--crate-type=rlib", "-Copt-level=3",
                       "-Coverflow-checks=yes", "-Ccodegen-units=256", "-Csave-temps",
                       "-Crelocation-model=pie", "spot.rs"], cwd=p, check=True)
        bodies = {}
        for obj in p.glob("*.rcgu.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            syms = elf.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                key = s.name
                if "drop_in_place" in key and "Vec" in key and "Event" in key:
                    key = "drop"
                if key not in ("drop", "large", "medium"):
                    continue
                idx = s["st_shndx"]
                sec = elf.get_section(idx)
                check(key not in bodies and s["st_value"] == 0 and
                      s["st_size"] == sec.data_size == (194 if key == "drop" else 138), "STT_FUNC")
                rows = []
                rel = elf.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == idx, "RELA target")
                for r in rel.iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    name = sym.name or elf.get_section(sym["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                fr = elf.get_section_by_name(".eh_frame").data()
                refs = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])
                        for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()}
                pc, = [i for i, t in refs.items() if t["st_shndx"] == idx]
                cie = pc - 4 - struct.unpack_from("<I", fr, pc - 4)[0]
                check(refs[cie + 19].name == "DW.ref.rust_eh_personality", "personality")
                ls = elf.get_section(refs[pc + 9]["st_shndx"])
                check(ls.name == ".gcc_except_table" + sec.name[5:], "LSDA")
                size = 4 + struct.unpack_from("<I", fr, pc - 8)[0]
                bodies[key] = (sec.data(), rows, fr[cie:cie+32], fr[pc-8:pc-8+size], ls.data())
        check(set(bodies) == {"large", "medium", "drop"}, "function set")
        return bodies


def place(va, raw, rows, dest):
    spec = CUR if len(raw) == 138 else DROP
    out = bytearray(raw)
    for (offset, kind, add, symbol), (pos, typ, fragment), addr in zip(rows, spec, dest, strict=True):
        check((offset, kind, add) == (pos, typ, -4) and fragment in symbol and
              raw[pos:pos+4] == bytes(4), "object field")
        struct.pack_into("<i", out, pos, addr + add - va - pos)
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--register", action="store_true")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(node) == SHA, "target")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    objects = build()
    check(build() == objects, "two builds")
    print("two identical builds, two boundary tests per build")
    elf = ELFFile(io.BytesIO(node))
    frames = {f["start"]: f for f in fde_extents.eh_frame_records(node)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dyn = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(va, size, name=".text"):
        section = elf.get_section_by_name(name)
        i = va - section["sh_addr"]
        check(0 <= i < i + size <= section.data_size, name)
        pos = section["sh_offset"] + i
        return node[pos:pos+size]

    def body(a):
        return read(a, frames[a]["end"] - a)

    def decode(a):
        code = body(a)
        ins = {i-a: (n, m, arg) for i, n, m, arg in cs.disasm_lite(code, a)}
        check(sum(t[0] for t in ins.values()) == len(code), "decode")
        return ins

    def edge(a, ins, off, size=5):
        n, op, arg = ins[off]
        check((n, op) == (size, "lea" if size == 7 else "jmp" if off == 0x5c else "call")
              and (size == 5 or "rip" in arg), "witness instruction")
        return a + off + n + struct.unpack_from("<i", body(a), off+n-4)[0]

    registry = json.loads((ROOT / "research/byte-windows/fp-orderbook.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"]}
    report = dict(target=SHA, source=sha((HERE / "spot.rs").read_bytes()), cases={})
    raw_pool, placed_pool = bytearray(), bytearray()
    updates = {}

    def compare(a, name, dest, witness):
        raw, rows, cie, fde, lsda = objects[name]
        placed = place(a, raw, rows, dest)
        ref = body(a)
        check(placed == ref, "complete FDE " + hex(a))
        frame = frames[a]
        c, f = bytearray(cie), bytearray(fde)
        check(dyn[0x64efa28] == 0x5cad7b0, "personality slot")
        struct.pack_into("<i", c, 19, 0x64efa28 - frame["cie"] - 19)
        struct.pack_into("<Ii", f, 4, frame["fde"]+4-frame["cie"], a-frame["fde"]-8)
        struct.pack_into("<i", f, 17, frame["lsda"] - frame["fde"] - 17)
        check(c == read(frame["cie"], len(c), ".eh_frame"), "CIE")
        if name == "medium":
            check(len(f) == 44 and f[-4:] == bytes(4), "final alignment")
            del f[-4:]
            struct.pack_into("<I", f, 0, len(f)-4)
        check(f == read(frame["fde"], len(f), ".eh_frame"), "FDE " + hex(a))
        check(lsda == read(frame["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            try:
                result = place(a, bad, rows, dest)
            except ValueError:
                continue
            check(result != ref, "body corruption")
        for i in range(len(rows)):
            wrong = dest.copy()
            wrong[i] += 8
            check(place(a, raw, rows, wrong) != ref, "wrong destination")
        check(place(a+1, raw, rows, dest) != ref and placed[:-1] != ref, "shift or truncation")
        diffs = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print(hex(a), hex(frame["end"]), len(raw)-len(diffs), "->", len(raw), "fields", len(rows),
              "CIE/FDE/LSDA", len(c), len(f), len(lsda), sha(placed))
        report["cases"][hex(a)] = dict(witness=witness, frame=frame, cie=cie.hex(), fde=fde.hex(),
            lsda=lsda.hex(), fields=rows, destinations=dest, raw_differences=diffs,
            offset=len(raw_pool), raw=sha(raw), placed=sha(placed))
        if a in CASES:
            item = old[a]
            prior = item["prior_candidate"] if item["evidence"] == REL+"/records.json" else item
            check(prior["source"]["body_sha256"] == sha(raw) and prior["target_body_sha256"] == sha(ref)
                  and prior["relocations"] and prior["end"] == frame["end"], "prior candidate")
            src = dict(path=REL+"/placed.bin", encoding="binary", offset=len(raw_pool), body_sha256=sha(placed))
            new = dict(prior, prior_candidate=prior, source=src, evidence=REL+"/records.json",
                       relocations=None, boundary_basis="Complete #115 FDE and Rust 1.95.0 STT_FUNC, placed from spot cancellation")
            check(item in (prior, new), "competing placement")
            updates[item["id"]] = new
        raw_pool.extend(raw)
        placed_pool.extend(placed)

    for a, (name, caller, cancel, base, perp) in CASES.items():
        mod, inline = decode(caller), decode(cancel)
        check(edge(caller, mod, 0x13f4) == a and edge(caller, mod, 0x1ce) == perp
              and edge(caller, mod, 0xbbc) == perp, "modify pairing")
        flush = edge(cancel, inline, 0xf0)
        check(edge(caller, mod, 0x1257) == edge(caller, mod, 0x161a) == flush, "journal pair")
        check(inline[0x2a][1:] == ("cmp", f"rdx, qword ptr [rsi + {base+16:#x}]")
              and inline[0x48][1:] == ("add", f"rdi, qword ptr [rsi + {base+8:#x}]"), "book vector")
        fields = [(0x134, 7), (0x13b, 6), (0x175, 5), (0x17d, 5), (0x182, 6)]
        dest = [edge(cancel, inline, off, n) for off, n in fields]
        loc, option, drop, resume, panic = dest
        path = b"l1/src/books.rs"
        check(read(loc + 8, 16, ".data.rel.ro") == struct.pack("<QII", len(path), 19, 47)
              and read(dyn[loc], len(path), ".rodata") == path, "Location")
        check(dyn[option] == 0x1680c10 and dyn[panic] == 0x1680cab and resume == 0x63f0a50, "runtime")
        peer = edge(cancel, inline, 0x160)
        check((drop, peer) == (0x5949320, 0x56265a0), "two vector drops")
        raw, rows, *_ = objects[name]
        check(place(a, raw, rows, [loc, option, peer, resume, panic]) != body(a), "wrong cleanup copy")
        twin = objects["large" if name == "medium" else "medium"]
        check(place(a, twin[0], twin[1], dest) != body(a), "wrong layout")
        compare(a, name, dest, dict(modify=caller, cancel=cancel, fields=fields, flush=flush, perp=perp))
    ins = decode(peer)
    sites = [(0x30, 5), (0x5c, 6), (0x90, 5), (0xae, 6), (0xb7, 5), (0xbc, 6)]
    calls = [edge(peer, ins, off, n) for off, n in sites]
    check(calls[0] == calls[2] == 0x5b0f5c0 and calls[0] in frames and calls[1] == calls[3]
          and calls[4:] == [resume, panic], "peer drop calls")
    compare(drop, "drop", calls, dict(peer=peer, fields=sites))
    files = {"records.json": (json.dumps(report, indent=2)+"\n").encode(),
             "raw.bin": raw_pool, "placed.bin": placed_pool}
    for key, content in files.items():
        if args.write:
            (HERE / key).write_bytes(content)
        check((HERE / key).read_bytes() == content, key)
    if args.register:
        check(HERE == ROOT / REL and len(updates) == 2, "registration")
        pins = json.loads((ROOT / "research/byte-windows.json").read_bytes())["evidence_sha256"]
        for key in (*files, "spot.rs", "verify.py", "offline.log", "README.md"):
            pins[REL+"/"+key] = sha((HERE / key).read_bytes())
        byte_windows_io.replace_windows(ROOT, updates, evidence_sha256=pins)


if __name__ == "__main__":
    main()
