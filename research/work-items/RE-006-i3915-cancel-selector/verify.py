"""Static comparison of the two cancellation ID selectors."""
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
PREFIX = "node115-cancel-selector-"
STARTS = (0x59130b0, 0x5913270)
FIELDS = (0xbe, 0x19f)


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
    data = frame.data()
    cie = data[:24]
    fde = data[pc-8:pc+52]
    check(struct.unpack_from("<IIII", fde) == (56, pc-4, 0, 433), "object FDE")
    return cie, fde


def check_frame(section, entry, cie, fde):
    raw = section.data()
    base = section["sh_addr"]
    pos = entry["fde"] - base
    parent = entry["cie"] - base
    check(entry["lsda"] is None and 0 <= parent < pos <= len(raw)-60, "bounds")
    check(len(cie) == 24 and raw[parent:parent+24] == cie, "CIE")
    placed = bytearray(fde)
    struct.pack_into("<Ii", placed, 4, pos+4-parent, entry["start"]-(entry["fde"]+8))
    check(placed == raw[pos:pos+60], "FDE")
    return placed.hex()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked",
                        "--release", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=HERE, check=True,
                       env=dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=80"))
        found = []
        for path in Path(tmp).glob("release/deps/state-*.state*.rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if "6select17h" not in sym.name or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(sym["st_shndx"])
                check(sec.name == ".text." + sym.name and sym["st_value"] == 0
                      and sym["st_size"] == sec.data_size == 433, "symbol extent")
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
    check(len(raw) == 433 and len(rows) == len(FIELDS), "extent/RELA count")
    out = bytearray(raw)
    check(rows[0]["symbol"] != rows[1]["symbol"], "specializations")
    for r, i, addr in zip(rows, FIELDS, dest, strict=True):
        check(r["offset"] == i and r["kind"] == 4 and r["addend"] == -4
              and r["width"] == 4 and "BTreeSet" in r["symbol"]
              and "9from_iter17h" in r["symbol"] and raw[i-1:i+4] == b"\xe8"+bytes(4),
              "PLT32 set collector")
        struct.pack_into("<i", out, i, addr+r["addend"]-(base+i))
    return bytes(out)


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("corruption survived")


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
    raw, rows, cie, frame = build()
    check((raw, rows, cie, frame) == build(), "unstable .text or RELA")
    print("two fresh builds identical", len(raw), sha(raw))
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    records = fde_extents.eh_frame_records(data)[1]
    fdes = {r["start"]: r["end"] for r in records}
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

    # Resolve direct and GOT-relative calls in the two collector families.
    def signature(start, nested=None):
        code = bytearray(body(start))
        calls = []
        decoded = 0
        for va, n, name, arg in cs.disasm_lite(bytes(code), start):
            decoded += n
            if name != "call":
                continue
            off = va - start
            if not (n == 5 and code[off] == 0xe8 or n == 6 and code[off:off+2] == b"\xff\x15"):
                return None
            field = off+n-4
            address = va+n+struct.unpack_from("<i", code, field)[0]
            calls.append((off, None if off == nested else address))
            code[field:field+4] = bytes(4)
        return (sha(code), calls) if decoded == len(code) else None

    primary = [branch(a, 0x1d1) for a in (0x58ef4f0, 0x58ef290)]
    check(signature(primary[0]) is not None and primary == [0x5346fe0, 0x5346be0] and signature(primary[0]) == signature(primary[1])
          and branch(primary[0], 0x42) == 0x5b84420, "primary pair")
    first = branch(0x58f6d70, 0x35d)
    check(first == branch(0x58f73d0, 0x35d) == 0x53483d0, "combined witness")
    pattern = signature(first, 0x2a)
    child = branch(first, 0x2a)
    check(pattern is not None and signature(child) is not None, "constructor decoding")
    check(child == 0x5b712f0 and len(body(child)) == 974, "combined child")
    others = [a for a, end in fdes.items() if end-a == 468 and a != first
              and signature(a, 0x2a) == pattern and len(body(branch(a, 0x2a))) == 974
              and signature(branch(a, 0x2a)) == signature(child)]
    check(others == [0x5346040], f"other matching constructor {list(map(hex, others))}")
    combined = [first, *others]
    print("constructors", list(map(hex, primary)), list(map(hex, combined)))
    print("nested", [hex(branch(a, 0x2a)) for a in combined])
    print("object CIE", cie.hex(), "FDE", frame.hex())
    windows, results = [], []
    bodies = b""
    section = elf.get_section_by_name(".eh_frame")
    for j, start in enumerate(STARTS):
        callers = [(0x58f43e0, 0x58f49a0), (0x58f40f0, 0x58f46b0)][j]
        check(all(branch(a, 0x171) == start for a in callers), "caller")
        entry, = [r for r in records if r["start"] == start]
        dest = [primary[j], combined[j]]
        edges = {a-start: (op, arg) for a, _, op, arg in cs.disasm_lite(body(start), start)}
        check(edges[13] == ("test", "ecx, ecx") and edges[15] == ("je", hex(start+0x63)),
              "zero mode")
        placed = place(raw, rows, start, dest)
        ref = body(start)
        check(placed == ref, "complete placed body")
        stats = byte_progress.compare(raw, ref, rows)
        check(stats["relocation_qualified"], "unplaced")
        unwind = check_frame(section, entry, cie, frame)
        reject(check_frame, section, entry, cie[:-1]+bytes([cie[-1]^1]), frame)
        reject(check_frame, section, entry, cie, frame[:-1]+bytes([frame[-1]^1]))
        reject(place, raw, rows[:-1], start, dest)
        reject(place, raw, [dict(rows[0], kind=9), rows[1]], start, dest)
        check(place(raw, rows, start+1, dest) != ref, "base shift")
        for k in range(2):
            wrong = dest.copy()
            wrong[k] = (primary, combined)[k][1-j]
            check(place(raw, rows, start, wrong) != ref, "other constructor")
        for i in [0, 0x128, 432, *FIELDS]:
            bad = bytearray(ref)
            bad[i] ^= 1
            check(placed != bad, "body change")
        print(hex(start), "unplaced", stats["raw_equal_bytes"], "placed 433/433",
              "12/12 controls", sha(placed), "FDE", hex(entry["fde"]), unwind)
        windows.append(dict(id=PREFIX+f"{start:x}", target="node115", component="orderbook",
            label=f"Book cancellation ID iterator selection (0x{start:x})", start=start,
            end=fdes[start], target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE and cancellation callers, Rust 1.95.0 STT_FUNC placed using outside callers and unique nested constructor twin",
            source=dict(path=PATH+"/bodies.bin", encoding="binary", offset=len(bodies),
                        body_sha256=sha(placed)), evidence=PATH+"/README.md", relocations=None))
        bodies += placed
        results.append(dict(fde=entry, linked_frame=unwind, raw=stats, destinations=dest,
            callers=callers, differences=[(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]))
    report = dict(target=dict(path=NODE, sha256=SHA), windows=windows, comparisons=results,
                  unplaced_sha256=sha(raw), relocations=rows, cie=cie.hex(), frame=frame.hex(),
                  primary_signature=signature(primary[0]), combined_signature=pattern,
                  child_signature=signature(child))
    files = {"windows.json": (json.dumps(report, indent=2)+"\n").encode(),
             "bodies.bin": bodies, "unplaced.bin": raw}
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
        # The registrar checks a byte-for-byte JSON round trip. The index
        # switched to two-space indentation while shards stayed compact.
        if (ROOT / "research/byte-windows.json").read_text().startswith("{\n  "):
            compact = register.dump

            def serialize(doc, newline, asc):
                if "shards" in doc:
                    return json.dumps(doc, indent=2, ensure_ascii=asc) + ("\n" if newline else "")
                return compact(doc, newline, asc)

            register.dump = serialize
        register.main()
    else:
        check(all(known[w["start"]] == w for w in windows), "registry")


if __name__ == "__main__":
    main()
