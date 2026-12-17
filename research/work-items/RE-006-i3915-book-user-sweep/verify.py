"""RE-006 #3915. Compare complete reason-14 book sweeps without placing operands."""
import argparse
import hashlib
import io
import json
import re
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
PREFIX = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Sweep, caller, call site, following side operation, per-user callback, removal.
CASES = [
    (0x58f8450, 0x5551d00, 0x5551eb4, 0x5a17790, 0x58f46b0, 0x58e1400),
    (0x58f8620, 0x5552cc0, 0x5552e74, 0x5a16b10, 0x58f40f0, 0x58e1f40),
]
FREE, RESUME = 0x64df4a0, 0x63f0a50
KEYS = 0x5b93830
OFFSETS = [0xfc, 0x15d, 0x183, 0x1b8, 0x1c0]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--lib", "--target-dir", tmp, "--", "-Csave-temps", "-Crelocation-model=pie"], cwd=HERE, check=True)
        objects = []
        for obj in Path(tmp).glob("release/deps/book-*.book*.rcgu.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            if elf.get_section_by_name(".text.sweep"):
                objects.append(elf)
        elf, = objects
        mode = "sweep"
        symbols = elf.get_section_by_name(".symtab")
        sec = ".text." + mode
        raw = elf.get_section_by_name(sec).data()
        sym, = symbols.get_symbol_by_name(mode)
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
              and elf.get_section(sym["st_shndx"]).name == sec and sym["st_size"] == len(raw), sec)
        rel = elf.get_section_by_name(".rela" + sec)
        check(elf.get_section(rel["sh_info"]).name == sec, "wrong RELA section")
        rows = []
        for r in rel.iter_relocations():
            symbol = symbols.get_symbol(r["r_info_sym"])
            name = symbol.name or elf.get_section(symbol["st_shndx"]).name
            rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                             addend=r["r_addend"], symbol=name))
        return raw, rows


def dynamic(elf, fdes):
    got = elf.get_section_by_name(".got")
    check(got["sh_addr"] <= FREE < got["sh_addr"] + got["sh_size"], "sdallocx slot")
    rel, = (r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == FREE)
    check(rel["r_info_type"] == 8 and rel["r_addend"] == 0x635de30
          and fdes[0x635de30] == 0x635ded5, "sdallocx RELATIVE")
    plt = elf.get_section_by_name(".plt")
    off = RESUME - plt["sh_addr"]
    check(0 <= off <= plt["sh_size"] - 6 and
          plt.data()[off:off+6] == b"\xff\x25" + struct.pack("<i", 0x64ee178-RESUME-6), "resume PLT")
    table = elf.get_section_by_name(".rela.plt")
    jump, = (r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178)
    check(jump["r_info_type"] == 7 and
          elf.get_section(table["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume",
          "resume JUMP_SLOT")
    print("GOT 0x64df4a0 -> FDE 0x635de30, PLT 0x63f0a50 -> 0x64ee178 _Unwind_Resume")


def compare(base, cancel, raw, rows, target):
    check(len(raw) == len(target) == 452, "extent")
    check([r["offset"] for r in rows] == OFFSETS, "RELA sites")
    expected = [KEYS, cancel, FREE, FREE, RESUME]
    for r, dest in zip(rows, expected):
        i = r["offset"]
        check(raw[i:i+4] == bytes(4) and r["addend"] == -4, "unplaced operand")
        name = r["symbol"]
        if dest == FREE:
            check(raw[i-2:i] == b"\xff\x15" and name == "_rjem_sdallocx" and r["kind"] == 9,
                  "sdallocx GOTPCREL")
        else:
            check(raw[i-1] == 0xe8 and r["kind"] == 4, "PLT32 call")
            if dest == KEYS:
                check("SpecFromIterNested" in name and "9from_iter17h" in name, "key collection")
            elif dest == cancel:
                check(re.fullmatch(r"\.text\._ZN4book6cancel17h[0-9a-f]{16}E", name), "callback")
            else:
                check(name == "_Unwind_Resume", "resume")
        check(base + i + 4 + struct.unpack_from("<i", target, i)[0] == dest, "wrong destination")
    stats = byte_progress.compare(raw, target, rows)
    check(stats["relocation_qualified"], "non-relocation difference")
    return stats, expected


def reject(*args):
    try:
        compare(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption")


def overlaps(entries, before):
    registry = byte_progress.load_registry(ROOT)
    for e in entries:
        hits = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < e["end"] and e["start"] < w["end"]]
        check(hits == ([] if before else [e]), "registry collision or drift " + e["id"])
    print("registry overlap check passed", "before" if before else "after")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true", help="initial registration only")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(node) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("release: 1.95.0\n" in rust and "host: x86_64-unknown-linux-gnu" in rust, "toolchain")
    print(HERE.name, SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(rust.strip())
    builds = [build(), build()]
    check(builds[0] == builds[1], "unstable code or RELA")
    print("two fresh offline locked builds identical for sweep section and RELA")
    elf = ELFFile(io.BytesIO(node))
    text = elf.get_section_by_name(".text")
    fdes = {f["start"]: f["end"] for f in fde_extents.eh_frame_records(node)[1]}
    dynamic(elf, fdes)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(start):
        end = fdes[start]
        va = text["sh_addr"]
        check(va <= start < end <= va + text["sh_size"], "text bounds")
        pos = text["sh_offset"] + start - va
        return node[pos:pos+end-start]

    def edge(start, site, destination):
        instructions = {a: (n, op, arg) for a, n, op, arg in decoder.disasm_lite(body(start), start)}
        check(destination in fdes and instructions.get(site) == (5, "call", hex(destination)),
              "missing call " + hex(site))

    records, entries = [], []
    payload, rows = builds[0]
    for base, caller, site, side, cancel, removal in CASES:
        edge(caller, site, base)
        edge(caller, site+0x15, side)
        edge(base, base+0xfb, KEYS)
        edge(base, base+0x15c, cancel)
        edge(cancel, cancel+0x22d, removal)
        edge(KEYS, KEYS+0x74, 0x5135280)
        target = body(base)
        stats, destinations = compare(base, cancel, payload, rows, target)
        for i in [0, 0x158] + OFFSETS:
            bad = bytearray(target)
            bad[i] ^= 1
            reject(base, cancel, payload, rows, bad)
        other, = (case[4] for case in CASES if case[4] != cancel)
        reject(base, other, payload, rows, target)
        reject(base, cancel, payload, rows[:-1], target)
        print(hex(site), "->", hex(base), "->", hex(cancel), "->", hex(removal),
              stats["bytes"], "bytes", stats["raw_equal_bytes"], "raw equal, 5/5 bindings, 9/9 controls")
        entries.append(dict(
            id=f"node115-book-users-{base:x}", label=f"Book user snapshot and reason-14 cancel ({base:#x})",
            component="orderbook", target="node115", start=base, end=fdes[base],
            target_body_sha256=digest(target), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 FDE, book and side caller, Rust 1.95.0 STT_FUNC and verified RELA",
            source=dict(path=PREFIX+"/bodies.bin", encoding="binary", offset=0,
                        body_sha256=digest(payload)), evidence=PREFIX+"/README.md",
            relocations=dict(path=PREFIX+"/records.json", pointer=["records", len(records), "relocations"])))
        records.append(dict(source_offset=0, source_body_sha256=digest(payload),
                            start=base, end=fdes[base], caller=caller, site=site, side=side,
                            cancel=cancel, removal=removal, relocations=rows,
                            destinations=destinations, comparison=stats))
    data = {"target_sha256": SHA, "records": records}
    files = {"bodies.bin": payload, "records.json": (json.dumps(data, indent=2)+"\n").encode()}
    if args.register:
        overlaps(entries, True)
        for name, content in files.items():
            (HERE / name).write_bytes(content)
        shard = ROOT / "research/byte-windows/fp-orderbook.json"
        book = json.loads(shard.read_bytes())
        book["windows"].extend(entries)
        shard.write_text(json.dumps(book, indent=2, ensure_ascii=False)+"\n")
        path = ROOT / "research/byte-windows.json"
        registry = json.loads(path.read_bytes())
        for name in [*files, "README.md"]:
            registry["evidence_sha256"][PREFIX+"/"+name] = digest((HERE / name).read_bytes())
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False)+"\n")
    for name, content in files.items():
        check((HERE / name).read_bytes() == content, name)
    overlaps(entries, False)


if __name__ == "__main__":
    main()
