"""Reproduce the two unmatched Vec specializations and check the exception data."""
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-006-i3915-cancel-selector"))
from verify import (SHA, NODE, ELFFile, check, sha, capstone, elftools, fde_extents,
                    byte_progress, reject)

FIELDS = [0x24, 0x71, 0x169, 0x175, 0x1ad, 0x1e4, 0x243, 0x349, 0x3a2, 0x3c2, 0x3ca]


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "-j4", "--offline",
                        "--locked", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=HERE, check=True,
                       env=dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=80"))
        found = []
        for path in sorted(Path(tmp).glob("release/deps/state-*.state*.rcgu.o")):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if "SpecFromIter" not in sym.name or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                idx = sym["st_shndx"]
                sec = obj.get_section(idx)
                check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size == 974,
                      "STT_FUNC extent")
                rel = obj.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == idx, "section")
                rows = []
                for r in rel.iter_relocations():
                    name = syms.get_symbol(r["r_info_sym"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, symbol=name,
                                     kind=r["r_info_type"], addend=r["r_addend"]))
                links = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])["st_shndx"]
                         for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
                         if r["r_info_type"] == 2 and r["r_addend"] == 0}
                pc, = [i for i, value in links.items() if value == idx]
                table = obj.get_section(links[pc+9])
                check(table.name == ".gcc_except_table"+sec.name[5:] and
                      obj.get_section_by_name(".rela"+table.name) is None, "LSDA link")
                frames = obj.get_section_by_name(".eh_frame").data()
                found.append((sec.data(), rows, frames[pc-8:pc+80], table.data()))
        result, = found
        return result


def compare(raw, rows, ref):
    check(len(raw) == len(ref) == 974 and [r["offset"] for r in rows] == FIELDS, "fields")
    for r in rows:
        i = r["offset"]
        got = i in (0x169, 0x175, 0x1ad, 0x3a2, 0x3c2)
        op = b"\xff\x15" if got else b"\xe8"
        check(r["kind"] == (9 if got else 4) and r["addend"] == -4
              and raw[i-len(op):i] == ref[i-len(op):i] == op, "call")
    stats = byte_progress.compare(raw, ref, rows)
    offsets = stats["non_relocation_difference_offsets"]
    check(not stats["relocation_qualified"] and len(offsets) == 34, "expected residual")
    # Diagnostic only. Do not rewrite or register either body.
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = [list(cs.disasm_lite(b, 0)) for b in (raw, ref)]
    for stream in decoded:
        check(sum(n for _, n, _, _ in stream) == 974, "incomplete decode")
    for left, right in zip(*decoded, strict=True):
        i, n, op, args = left
        check(left[:3] == right[:3], "instruction boundary or opcode")
        if any(i <= off < i+n for off in offsets):
            other = args.replace("r14", "tmp").replace("r15", "r14").replace("tmp", "r15")
            check(other != args and other == right[3], "unexpected operands")
    return stats


def metadata(frame, table, fde, lsda):
    for f, n in [(frame, 88), (fde, 84)]:
        check(len(f) == n and struct.unpack_from("<I8xIB", f) == (n-4, 974, 4), "frame")
    check(frame[21:] == fde[21:] + bytes(4), "CFI")
    check(table == lsda and len(table) == 28 and table[:4] == bytes.fromhex("ffff0118"), "LSDA")


def main():
    data = (ROOT / NODE).read_bytes()
    check(sha(data) == SHA, "input")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    raw, rows, frame, table = build()
    check((raw, rows, frame, table) == build(), "two builds diverged")
    print("unplaced", sha(raw), "CFI", frame[21:].hex(), "LSDA", table.hex())
    for row in rows:
        print(row)
    elf = ELFFile(io.BytesIO(data))
    entries = fde_extents.eh_frame_records(data)[1]

    def read(section, addr, n):
        sec = elf.get_section_by_name(section)
        off = addr - sec["sh_addr"]
        check(0 <= off <= sec["sh_size"]-n, "bounds")
        i = sec["sh_offset"]+off
        return data[i:i+n]

    def flip(b):
        return bytes([b[0] ^ 1]) + b[1:]

    for start, caller in [(0x5b712f0, 0x53483d0), (0x5ba2d60, 0x5346040)]:
        entry, = [r for r in entries if r["start"] == start]
        site = caller+0x2a
        code, delta = struct.unpack("<Bi", read(".text", site, 5))
        check(code == 0xe8 and site+5+delta == start, "direct edge")
        ref = read(".text", start, entry["end"]-start)
        stats = compare(raw, rows, ref)
        fde = read(".eh_frame", entry["fde"], 84)
        lsda = read(".gcc_except_table", entry["lsda"], 28)
        metadata(frame, table, fde, lsda)
        reject(compare, raw, rows[:-1], ref)
        reject(compare, raw, rows, flip(ref))
        reject(compare, raw, rows, ref[:-1])
        reject(metadata, frame, table, fde[:21]+flip(fde[21:]), lsda)
        reject(metadata, frame, table, fde, flip(lsda))
        print(hex(start), entry, sha(ref), stats["raw_equal_bytes"], "raw equal",
              "unmatched", stats["non_relocation_difference_offsets"], "5/5 controls")


if __name__ == "__main__":
    main()
