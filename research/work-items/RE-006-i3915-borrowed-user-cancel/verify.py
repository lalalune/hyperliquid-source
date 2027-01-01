"""RE-006 #3915. Compare complete per-user book cancellation without placing operands."""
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
PREFIX = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# User cancel, reason-12 caller, removal.
CASES = [(0x58f43e0, 0x58fa2a0, 0x58e2a80), (0x58f49a0, 0x58fa8c0, 0x58e36c0)]
MEMCMP, PANIC, RESUME = 0x64dfb50, 0x64df4c0, 0x63f0a50
BINDINGS = [
    (0xb3, "memcmp", MEMCMP),
    (0x11f, "16binary_search_by17h", 0x57f7bd0),
    (0x172, "book3ids17h", 0x59130b0),
    (0x1e7, "10dying_next17h", 0x51e1590),
    (0x219, "book6unlink17h", None),
    (0x237, "10dying_next17h", 0x51e1590),
    (0x259, "book6remove17h", 0x4ddc580),
    (0x274, "book..Value$u20$as$u20$core..ops..drop..Drop", 0x5957d20),
    (0x2a7, "10dying_next17h", 0x51e1590),
    (0x2ba, "_Unwind_Resume", RESUME),
    (0x2c0, "panic_in_cleanup", PANIC),
]
OFFSETS = [i for i, _, _ in BINDINGS]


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
            if elf.get_section_by_name(".text.cancel"):
                objects.append(elf)
        elf, = objects
        mode = "cancel"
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
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {r["r_offset"]: r for r in dyn.iter_relocations()
             if r["r_offset"] in (MEMCMP, PANIC)}
    for slot in slots:
        check(got["sh_addr"] <= slot < got["sh_addr"] + got["sh_size"], "GOT slot")
    check(slots[PANIC]["r_info_type"] == 8 and slots[PANIC]["r_addend"] == 0x1680cab
          and 0x1680cab in fdes, "panic_in_cleanup RELATIVE")
    check(slots[MEMCMP]["r_info_type"] == 6 and
          elf.get_section(dyn["sh_link"]).get_symbol(slots[MEMCMP]["r_info_sym"]).name == "memcmp",
          "memcmp GLOB_DAT")
    plt = elf.get_section_by_name(".plt")
    off = RESUME - plt["sh_addr"]
    check(0 <= off <= plt["sh_size"] - 6 and
          plt.data()[off:off+6] == b"\xff\x25" + struct.pack("<i", 0x64ee178-RESUME-6), "resume PLT")
    table = elf.get_section_by_name(".rela.plt")
    jump, = (r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178)
    check(jump["r_info_type"] == 7 and
          elf.get_section(table["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume",
          "resume JUMP_SLOT")
    print("GOT 0x64dfb50 memcmp, 0x64df4c0 -> FDE 0x1680cab, PLT 0x63f0a50 -> 0x64ee178 _Unwind_Resume")


def compare(base, removal, raw, rows, target):
    check(len(raw) == len(target) == 708, "extent")
    check([r["offset"] for r in rows] == OFFSETS, "RELA sites")
    expected = []
    for r, (i, symbol, destination) in zip(rows, BINDINGS):
        dest = destination if destination is not None else removal
        check(raw[i:i+4] == bytes(4) and r["addend"] == -4, "unplaced operand")
        check(symbol in r["symbol"], "unexpected symbol " + r["symbol"])
        if dest in (MEMCMP, PANIC):
            check(raw[i-2:i] == b"\xff\x15" and r["kind"] == 9, "GOTPCREL")
        else:
            check(raw[i-1] == 0xe8 and r["kind"] == 4, "PLT32 call")
        check(base + i + 4 + struct.unpack_from("<i", target, i)[0] == dest, "wrong destination")
        expected.append(dest)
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
    print("two fresh offline locked builds identical for cancel section and RELA")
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
    dispatchers = {0x58fa2a0: 0x54ca190, 0x58fa8c0: 0x54c9c70}
    for base, caller, removal in CASES:
        dispatcher = dispatchers[caller]
        edge(dispatcher, dispatcher+0x164, caller)
        instructions = {a: (op, arg) for a, _, op, arg in decoder.disasm_lite(body(caller), caller)}
        check(instructions[caller+0x242] == ("mov", "edx, 1")
              and instructions[caller+0x24d] == ("mov", "r9d, 0xc"), "sweep mode and reason")
        reads = {a: (op, arg) for a, _, op, arg in decoder.disasm_lite(body(removal), removal)}
        check(reads[removal+0x27] == ("mov", "eax, dword ptr [rdx + 0x10]")
              and reads[removal+0x2e] == ("movups", "xmm0, xmmword ptr [rdx]"), "20-byte argument")
        edge(caller, caller+0x253, base)
        for i, _, dest in BINDINGS:
            if dest not in (MEMCMP, PANIC, RESUME):
                edge(base, base+i-1, removal if dest is None else dest)
        target = body(base)
        stats, destinations = compare(base, removal, payload, rows, target)
        for i in [0, 0x205] + OFFSETS:
            bad = bytearray(target)
            bad[i] ^= 1
            reject(base, removal, payload, rows, bad)
        other, = (case[2] for case in CASES if case[2] != removal)
        reject(base, other, payload, rows, target)
        reject(base, removal, payload, rows[:-1], target)
        print(hex(dispatcher+0x164), "->", hex(caller), "reason 12 at call", hex(caller+0x253), "->", hex(base), "->", hex(removal),
              stats["bytes"], "bytes", stats["raw_equal_bytes"], "raw equal, 11/11 bindings, 15/15 controls")
        entries.append(dict(
            id=f"node115-borrowed-user-cancel-{base:x}", label=f"Book cancellation with shared user argument ({base:#x})",
            component="orderbook", target="node115", start=base, end=fdes[base],
            target_body_sha256=digest(target), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 FDE, reason-12 sweep caller, Rust 1.95.0 STT_FUNC and verified RELA",
            source=dict(path=PREFIX+"/bodies.bin", encoding="binary", offset=0,
                        body_sha256=digest(payload)), evidence=PREFIX+"/README.md",
            relocations=dict(path=PREFIX+"/records.json", pointer=["records", len(records), "relocations"])))
        records.append(dict(source_offset=0, source_body_sha256=digest(payload),
                            start=base, end=fdes[base], dispatcher=dispatcher, caller=caller, site=caller+0x253,
                            removal=removal, relocations=rows,
                            destinations=destinations, comparison=stats))
    data = {"target_sha256": SHA, "records": records}
    files = {"bodies.bin": payload, "records.json": (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()}
    if args.register:
        overlaps(entries, True)
        for name, content in files.items():
            (HERE / name).write_bytes(content)
        shard = ROOT / "research/byte-windows/fp-orderbook.json"
        book = json.loads(shard.read_bytes())
        book["windows"].extend(entries)
        shard.write_text(json.dumps(book, indent=2, ensure_ascii=False, sort_keys=True)+"\n")
        path = ROOT / "research/byte-windows.json"
        registry = json.loads(path.read_bytes())
        for name in [*files, "README.md"]:
            registry["evidence_sha256"][PREFIX+"/"+name] = digest((HERE / name).read_bytes())
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    for name, content in files.items():
        check((HERE / name).read_bytes() == content, name)
    overlaps(entries, False)


if __name__ == "__main__":
    main()
