"""Replay the two post-cancel drops. No original body supplies a displacement."""
import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PATH = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
PREFIX = "node115-book-state-drop-"
# Pair both ways explicitly. The map-drop choice is a linkage hypothesis.
CASES = [
    (0x5957d20, 0x58c2910, [0x58f43e0, 0x58f49a0], 0x273),
    (0x5957df0, 0x58c27a0, [0x58f40f0, 0x58f46b0], 0x293),
]
FIELDS = [
    (0xd, "BTreeMap", "primary"), (0x25, "_rjem_sdallocx", "free"),
    (0x42, "BTreeMap", "tree"), (0x4b, "VecDeque", "deque"),
    (0x68, "_rjem_sdallocx", "free"), (0x89, "_rjem_sdallocx", "free"),
    (0x91, "_Unwind_Resume", "resume"), (0xac, "_rjem_sdallocx", "free"),
    (0xb8, "drop_in_place$LT$state..Map", "map"), (0xc0, "_Unwind_Resume", "resume"),
    (0xc6, "panic_in_cleanup", "panic"),
]


def check(value, msg):
    if not value:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked",
                        "--release", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=HERE, check=True)
        found = []
        for path in Path(tmp).glob("release/deps/state-*.state*.rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if "drop_in_place$LT$state..State$GT$" not in sym.name or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(sym["st_shndx"])
                check(sec.name == ".text." + sym.name and sym["st_value"] == 0
                      and sym["st_size"] == sec.data_size == 202, "symbol extent")
                rel = elf.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == sym["st_shndx"], "RELA section")
                rows = []
                for r in rel.iter_relocations():
                    s = symbols.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, addend=r["r_addend"],
                                     kind=r["r_info_type"], symbol=name))
                links = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"])["st_shndx"]
                         for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                         if r["r_info_type"] == 2 and r["r_addend"] == 0}
                pc, = [i for i, idx in links.items() if idx == sym["st_shndx"]]
                table = elf.get_section(links[pc+9])
                check(table.name == ".gcc_except_table"+sec.name[5:] and
                      elf.get_section_by_name(".rela"+table.name) is None, "LSDA link")
                frames = elf.get_section_by_name(".eh_frame").data()
                found.append((sec.data(), rows, frames[pc-8:pc+68], table.data()))
        result, = found
        return result


def place(raw, rows, base, dest):
    check(len(raw) == 202 and len(rows) == len(FIELDS), "extent/RELA count")
    out = bytearray(raw)
    for r, (i, symbol, role) in zip(rows, FIELDS):
        got = role in ("free", "panic")
        op = (b"\xff\x25" if i == 0x68 else b"\xff\x15") if got else (b"\xe9" if i == 0x42 else b"\xe8")
        check(r["offset"] == i and r["kind"] == (9 if got else 4) and r["addend"] == -4
              and r["width"] == 4 and symbol in r["symbol"] and raw[i:i+4] == bytes(4)
              and raw[i-len(op):i] == op, "RELA binding")
        struct.pack_into("<i", out, i, dest[role] + r["addend"] - (base + i))
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / NODE).read_bytes()
    check(sha(data) == SHA, "node digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    check("rustc 1.95.0 " in version and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(version.strip())
    raw, rows, frame, exception_table = build()
    check((raw, rows, frame, exception_table) == build(), "unstable .text or RELA")
    print("two fresh builds identical", len(raw), sha(raw))
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    entries = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    fdes = {a: r["end"] for a, r in entries.items()}

    def read(name, addr, n):
        sec = elf.get_section_by_name(name)
        off = addr - sec["sh_addr"]
        check(0 <= off <= sec["sh_size"]-n, "section bounds")
        i = sec["sh_offset"] + off
        return data[i:i+n]

    def metadata(target, lsda):
        check(struct.unpack_from("<I8xIB", frame) == (72, 202, 4) and
              struct.unpack_from("<I8xIB", target) == (68, 202, 4), "headers")
        check(frame[21:] == target[21:] + bytes(4), "CFI")
        check(len(exception_table) == 40 and exception_table == lsda, "LSDA")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(a):
        end = fdes[a]
        check(text["sh_addr"] <= a < end <= text["sh_addr"] + text["sh_size"], "text")
        pos = text["sh_offset"] + a - text["sh_addr"]
        return data[pos:pos+end-a]

    def branch(start, off, op="call"):
        site = start + off
        ins = {a: (size, name, arg) for a, size, name, arg in cs.disasm_lite(body(start), start)}
        size, name, arg = ins[site]
        check(size == 5 and name == op, "direct edge")
        return int(arg, 16)

    registry = byte_progress.load_registry(ROOT)
    known = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}

    def witness(addr, label):
        w = known[addr]
        check(label in w["label"] and sha(body(addr)) == w["target_body_sha256"], "helper")
        return addr

    got = elf.get_section_by_name(".got")
    slots = {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8 and got["sh_addr"] <= r["r_offset"] < got["sh_addr"] + got["sh_size"]:
            slots.setdefault(r["r_addend"], []).append(r["r_offset"])
    free, = slots[witness(0x635de30, "_rjem_sdallocx")]
    panic, = slots[witness(0x1680cab, "panic_in_cleanup")]
    table = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(table["sh_link"])
    jump, = [r["r_offset"] for r in table.iter_relocations() if r["r_info_type"] == 7
             and syms.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    blob = plt.data()
    resume, = [plt["sh_addr"] + i for i in range(len(blob)-5) if blob[i:i+2] == b"\xff\x25"
               and plt["sh_addr"] + i + 6 + struct.unpack_from("<i", blob, i+2)[0] == jump]
    windows, results, placed = [], [], bytearray()
    for start, source, callers, site in CASES:
        check(len(body(source)) == 368, "cleanup witness extent")
        nested = witness(branch(source, 0x13e), "Result")
        dest = dict(free=free, panic=panic, resume=resume, map=nested,
                    primary=witness(branch(source, 0x15d), "BTreeMap"),
                    tree=witness(branch(nested, 0x19, "jmp"), "BTreeMap"),
                    deque=witness(branch(nested, 0x21), "VecDeque"))
        check(branch(source, 0x165) == resume, "cleanup resume")
        for caller in callers:
            check(branch(caller, site) == start, "post-cancel edge")
        linked = place(raw, rows, start, dest)
        entry = entries[start]
        target = read(".eh_frame", entry["fde"], 72)
        lsda = read(".gcc_except_table", entry["lsda"], 40)
        metadata(target, lsda)
        for a, b in [(target[:21]+bytes([target[21]^1])+target[22:], lsda),
                     (target, lsda[:-1]+bytes([lsda[-1]^1]))]:
            try:
                metadata(a, b)
            except ValueError:
                continue
            raise ValueError("metadata corruption accepted")
        print(hex(start), "FDE", hex(entry["fde"]), target[21:].hex(),
              "LSDA", hex(entry["lsda"]), lsda.hex(), "2/2 controls")
        ref = body(start)
        check(linked == ref, "complete body")
        stats = byte_progress.compare(raw, ref, rows)
        check(stats["relocation_qualified"], "unlinked non-relocation difference")
        other = branch(next(s for _, s, _, _ in CASES if s != source), 0x13e)
        check(place(raw, rows, start, dict(dest, map=other)) != ref, "swapped map accepted")
        check(place(raw, rows, start+1, dest) != ref, "VA shift accepted")
        for i in [0, 0x58, 201] + [x[0] for x in FIELDS]:
            bad = bytearray(ref)
            bad[i] ^= 1
            check(linked != bad, "corrupt target accepted")
        for badrows in [rows[:-1], [dict(rows[0], kind=9)] + rows[1:]]:
            try:
                place(raw, badrows, start, dest)
            except ValueError:
                continue
            raise ValueError("invalid RELA accepted")
        print(hex(start), "callers", [hex(a+site) for a in callers], "unplaced equal",
              stats["raw_equal_bytes"], "placed 202/202 controls 18/18", sha(linked))
        print({k: hex(v) for k, v in dest.items()})
        results.append(dict(start=start, end=fdes[start], callers=[a+site for a in callers],
                            cleanup_witness=source, destinations=dest, raw=stats,
                            differences=[(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]))
        windows.append(dict(id=PREFIX+f"{start:x}", target="node115", component="orderbook",
                            label=f"Book cancellation user state drop ({start:#x}, projected payloads)",
                            start=start, end=fdes[start], target_body_sha256=sha(ref),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 .text FDE, post-cancel calls, Rust 1.95.0 STT_FUNC placed from sibling cleanup and ELF slots",
                            source=dict(path=PATH+"/bodies.bin", encoding="binary", offset=len(placed),
                                        body_sha256=sha(linked)), evidence=PATH+"/README.md", relocations=None))
        placed.extend(linked)
    report = dict(target=dict(path=NODE, sha256=SHA), windows=windows, results=results,
                  unplaced_sha256=sha(raw), relocations=rows, roles=[role for _, _, role in FIELDS])
    files = {"windows.json": (json.dumps(report, indent=2)+"\n").encode(),
             "bodies.bin": placed, "unplaced.bin": raw}
    for name, content in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check(path.read_bytes() == content, name)
    for w in windows:
        other = known[w["start"]]
        check(other["end"] == w["end"] and other["target_body_sha256"] == w["target_body_sha256"],
              "existing window extent and digest")


if __name__ == "__main__":
    main()
