"""RE-006 #3915. Compare complete linked-cancel wrappers without placing operands."""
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
# RE-006-node115-modify-cancel-replace, failed re-placement, CGU B only.
# Entry, ABI, caller, use, tree, recursive use, removal use, removal.
CASES = [
    (0x58ed660, "copied",   0x555d440, 0x555ea27, 0x58e06e0, 0x58e0aac, 0x58e0aec, 0x58e1f40),
    (0x58ed7a0, "borrowed", 0x555d440, 0x555e1f0, 0x58e0280, 0x58e0656, 0x58e0694, 0x58e2a80),
    (0x58ed8c0, "borrowed", 0x555f0d0, 0x555fe80, 0x58e0fa0, 0x58e1376, 0x58e13b4, 0x58e36c0),
    (0x58ed9e0, "copied",   0x555f0d0, 0x55606b7, 0x58e0b40, 0x58e0f0c, 0x58e0f4c, 0x58e1400),
]
FREE, RESUME = 0x64df4a0, 0x63f0a50
OFFSETS = {"borrowed": [0x5c, 0x7f, 0xab, 0xda, 0xef, 0x112, 0x11a],
           "copied": [0x7e, 0xa2, 0xc0, 0xf0, 0x106, 0x129, 0x131]}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--lib", "--target-dir", tmp, "--", "-Csave-temps"], cwd=HERE, check=True)
        obj, = Path(tmp).glob("release/deps/linked-*.linked*.rcgu.o")
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
    result = {}
    symbols = elf.get_section_by_name(".symtab")
    for mode in OFFSETS:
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
        result[mode] = raw, rows
    return result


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


def compare(base, mode, tree, raw, rows, target):
    check(len(raw) == len(target) == {"copied": 309, "borrowed": 286}[mode], "extent")
    check([r["offset"] for r in rows] == OFFSETS[mode], "RELA sites")
    expected = [tree, FREE, FREE, RESUME, FREE, FREE, RESUME]
    for r, dest in zip(rows, expected):
        i = r["offset"]
        check(raw[i:i+4] == bytes(4) and r["addend"] == -4, "unplaced operand")
        if dest == FREE:
            opcode = b"\xff\x25" if i == 0xab else b"\xff\x15"
            check(r["symbol"] == "_rjem_sdallocx" and r["kind"] == 9, "free binding")
        else:
            opcode = b"\xe8"
            name = r["symbol"]
            if dest == tree:
                check(re.fullmatch(r"\.text\._ZN6linked\d+tree_" + mode + r"17h[0-9a-f]{16}E", name),
                      "tree identity")
            else:
                check(name == "_Unwind_Resume", "resume identity")
            check(r["kind"] == 4, "PLT32")
        check(raw[i-len(opcode):i] == opcode, "call or tail jump")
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
    print("two fresh offline locked builds identical for both sections and RELA")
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
    payload = b""
    offsets = {}
    for mode, (raw, _) in builds[0].items():
        offsets[mode] = len(payload)
        payload += raw
    for base, mode, caller, site, tree, recursion, removal, leaf in CASES:
        edge(caller, site, base)
        edge(tree, recursion, tree)
        edge(tree, removal, leaf)
        edge(base, base + OFFSETS[mode][0] - 1, tree)
        raw, rows = builds[0][mode]
        target = body(base)
        stats, destinations = compare(base, mode, tree, raw, rows, target)
        for i in [0] + OFFSETS[mode]:
            bad = bytearray(target)
            bad[i] ^= 1
            reject(base, mode, tree, raw, rows, bad)
        other, = (case[4] for case in CASES if case[1] == mode and case[4] != tree)
        reject(base, mode, other, raw, rows, target)
        reject(base, mode, tree, raw, rows[:-1], target)
        print(hex(site), "->", hex(base), mode, "->", hex(tree), "->", hex(leaf),
              stats["bytes"], "bytes", stats["raw_equal_bytes"], "raw equal, 7/7 bindings, 10/10 controls")
        entries.append(dict(
            id=f"node115-linked-cancel-{base:x}", label=f"Linked order cancel ({mode} user, {base:#x})",
            component="orderbook", target="node115", start=base, end=fdes[base],
            target_body_sha256=digest(target), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 FDE, failed replacement caller, Rust 1.95.0 STT_FUNC and verified RELA",
            source=dict(path=PREFIX+"/bodies.bin", encoding="binary", offset=offsets[mode],
                        body_sha256=digest(raw)), evidence=PREFIX+"/README.md",
            relocations=dict(path=PREFIX+"/records.json", pointer=["records", len(records), "relocations"])))
        records.append(dict(source_offset=offsets[mode], source_body_sha256=digest(raw),
                            start=base, end=fdes[base], caller=caller, site=site, mode=mode,
                            tree=tree, recursive_site=recursion, removal_site=removal, removal=leaf,
                            relocations=rows, destinations=destinations, comparison=stats))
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
