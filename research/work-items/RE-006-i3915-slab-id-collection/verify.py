"""Compare primary slab ID collection. Adapted from RE-006-i3915-user-state-drop. No original body supplies a displacement."""
import argparse
import hashlib
import io
import os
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
PREFIX = "node115-book-id-collection-"
START = 0x5b84420
FIELDS = [
    (0x24, "4next17h", "next"), (0x69, "_rjem_malloc", "alloc"),
    (0xe4, "4next17h", "next"), (0x141, "do_reserve_and_handle", "reserve"),
    (0x1a0, "handle_error", "error"), (0x1c0, "_rjem_sdallocx", "free"),
    (0x1c8, "_Unwind_Resume", "resume"),
]


def check(value, msg):
    if not value:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def object_unwind(elf, index):
    frame = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.eh_frame")
    check(elf.get_section(rel["sh_info"]).name == frame.name, "frame RELA")
    syms = elf.get_section(rel["sh_link"])
    entries = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])["st_shndx"]
               for r in rel.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0
               and syms.get_symbol(r["r_info_sym"])["st_value"] == 0}
    pc, = [i for i, idx in entries.items() if idx == index]
    lsda = elf.get_section(entries[pc+9])
    check(lsda.name == ".gcc_except_table" + elf.get_section(index).name[5:], "LSDA section")
    check(elf.get_section_by_name(".rela" + lsda.name) is None, "unexpected LSDA relocation")
    return frame.data()[pc-8:pc+80], lsda.data()


def unwind(data, elf, entry, frame, table):
    def read(section, addr, n):
        sec = elf.get_section_by_name(section)
        offset = addr - sec["sh_addr"]
        check(0 <= offset <= sec["sh_size"] - n, "metadata extent")
        start = sec["sh_offset"] + offset
        return data[start:start+n]

    target = read(".eh_frame", entry["fde"], 84)
    for f, n in [(target, 84), (frame, 88)]:
        check(len(f) == n and struct.unpack_from("<I8xIB", f) == (n-4, 460, 4), "FDE format")
    check(frame[21:] == target[21:] + bytes(4), "CFI instructions")
    check(len(table) == 28 and table[:4] == bytes.fromhex("ffff0117")
          and table == read(".gcc_except_table", entry["lsda"], len(table)), "LSDA bytes")


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked",
                        "--release", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=HERE, check=True,
                       env=dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=80"))
        found = []
        for path in sorted(Path(tmp).glob("release/deps/selection-*.selection*.rcgu.o")):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if "SpecFromIter" not in sym.name or "9from_iter17h" not in sym.name or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(sym["st_shndx"])
                check(sec.name == ".text." + sym.name and sym["st_value"] == 0
                      and sym["st_size"] == sec.data_size == 460, "symbol extent")
                rel = elf.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == sym["st_shndx"], "RELA section")
                rows = []
                for r in rel.iter_relocations():
                    s = symbols.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, addend=r["r_addend"],
                                     kind=r["r_info_type"], symbol=name))
                found.append((sec.data(), rows, *object_unwind(elf, sym["st_shndx"])))
        result, = found
        return result


def place(raw, rows, base, dest):
    check(len(raw) == 460 and len(rows) == len(FIELDS), "extent/RELA count")
    out = bytearray(raw)
    for r, (i, symbol, role) in zip(rows, FIELDS):
        got = role in ("free", "alloc", "error")
        op = b"\xff\x15" if got else b"\xe8"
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
    raw, rows, frame, table_bytes = build()
    check((raw, rows, frame, table_bytes) == build(), "unstable .text or RELA")
    print("two fresh builds identical", len(raw), sha(raw))
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    records = fde_extents.eh_frame_records(data)[1]
    fdes = {r["start"]: r["end"] for r in records}
    entry, = [r for r in records if r["start"] == START]
    unwind(data, elf, entry, frame, table_bytes)
    for original in (frame, table_bytes):
        bad = bytearray(original)
        bad[-2] ^= 1
        try:
            unwind(data, elf, entry, bad if original is frame else frame,
                   bad if original is table_bytes else table_bytes)
        except ValueError:
            continue
        raise ValueError("bad metadata")
    print("FDE", hex(entry["fde"]), "CFI tail", frame[21:].hex(),
          "LSDA", hex(entry["lsda"]), table_bytes.hex(), "2/2 controls")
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
    alloc, = slots[witness(0x6355830, "_rjem_malloc")]
    error, = slots[witness(0x141e264, "handle_error")]
    table = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(table["sh_link"])
    jump, = [r["r_offset"] for r in table.iter_relocations() if r["r_info_type"] == 7
             and syms.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    blob = plt.data()
    resume, = [plt["sh_addr"] + i for i in range(len(blob)-5) if blob[i:i+2] == b"\xff\x25"
               and plt["sh_addr"] + i + 6 + struct.unpack_from("<i", blob, i+2)[0] == jump]
    sibling = 0x5b712f0
    dest = dict(free=free, alloc=alloc, error=error, resume=resume,
                next=witness(branch(sibling, 0x23), "btree::map::Iter"),
                reserve=witness(branch(sibling, 0x348), "do_reserve_and_handle"))
    check(len(body(sibling)) == 974 and branch(sibling, 0x1e3) == dest["next"], "sibling")
    edges = []
    for cancel, selector, collector in [(0x58f43e0, 0x59130b0, 0x5346fe0),
                                        (0x58f49a0, 0x59130b0, 0x5346fe0),
                                        (0x58f40f0, 0x5913270, 0x5346be0),
                                        (0x58f46b0, 0x5913270, 0x5346be0)]:
        check(branch(cancel, 0x171) == selector and branch(selector, 0xbd) == collector
              and branch(collector, 0x42) == START, "caller path")
        ins = {a: (name, arg) for a, _, name, arg in cs.disasm_lite(body(selector), selector)}
        check(ins[selector+13] == ("test", "ecx, ecx")
              and ins[selector+15] == ("je", hex(selector+0x63)), "primary-only branch")
        edges.append([hex(cancel), hex(selector), hex(collector), hex(START)])
    placed = place(raw, rows, START, dest)
    ref = body(START)
    check(ref == placed, "complete placed section")
    stats = byte_progress.compare(raw, ref, rows)
    check(stats["relocation_qualified"], "non-relocation difference")
    check(place(raw, rows, START+1, dest) != ref, "VA shift")
    for role in dest:
        check(place(raw, rows, START, {**dest, role: dest[role]+8}) != ref, "bad binding")
    for i in [0, 0x55, 0x5b, 459] + [x[0] for x in FIELDS]:
        bad = bytearray(ref)
        bad[i] ^= 1
        check(placed != bad, "target corruption")
    for badrows in [rows[:-1], [dict(rows[0], kind=9)] + rows[1:]]:
        try:
            place(raw, badrows, START, dest)
        except ValueError:
            continue
        raise ValueError("bad RELA")
    print(edges)
    print({k: hex(v) for k, v in dest.items()})
    print(hex(START), "unplaced equal", stats["raw_equal_bytes"], "placed 460/460",
          "20/20 controls", sha(placed))
    window = dict(id=PREFIX+f"{START:x}", target="node115", component="orderbook",
                  label="Book cancellation primary slab ID filter and Vec collection (0x5b84420)",
                  start=START, end=fdes[START], target_body_sha256=sha(ref),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 .text FDE, two primary-only branch callers, Rust 1.95.0 STT_FUNC placed from sibling collector and ELF slots",
                  source=dict(path=PATH+"/bodies.bin", encoding="binary", offset=0,
                              body_sha256=sha(placed)), evidence=PATH+"/README.md", relocations=None)
    windows = [window]
    report = dict(target=dict(path=NODE, sha256=SHA), windows=windows, paths=edges, raw=stats,
                  unplaced_sha256=sha(raw), relocations=rows, roles=[role for _, _, role in FIELDS],
                  sibling=sibling, destinations=dest, fde=entry,
                  cfi=frame[21:].hex(), lsda=table_bytes.hex(),
                  differences=[(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y])
    files = {"windows.json": (json.dumps(report, indent=2)+"\n").encode(),
             "bodies.bin": placed, "unplaced.bin": raw}
    for name, content in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check(path.read_bytes() == content, name)
    if args.write:
        sys.path.insert(0, str(HERE.parent / "RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PATH, PREFIX
        register.PINNED = (*files, "README.md")
        register.main()
    else:
        check(all(known[w["start"]] == w for w in windows), "registry")


if __name__ == "__main__":
    main()
