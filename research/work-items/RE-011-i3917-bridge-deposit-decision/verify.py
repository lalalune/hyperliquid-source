"""Rebuild the Node 115 Bridge2 deposit decision projection. No target execution."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3F0E670, 0x3F0E91A
FREE, PANIC = 0x64DF4A0, 0x64DF4C0
VALIDATORS, MEMBERS = 0x3911120, 0x39094E0
UNWIND = 0x63F0A50
EDGES = {51: 0x368D380, 326: FREE, 375: VALIDATORS, 493: FREE, 551: MEMBERS,
         664: 0x3F1C650, 672: UNWIND, 678: PANIC}


def remap_std():
    """Keep std paths at /rustc/COMMIT/ (as in 115) when the toolchain has rust-src installed."""
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    info = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith("commit-hash:"))
    return "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s" % (sysroot, commit)


def build(tmp):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--target-dir", tmp, "--", "-Csave-temps", remap_std()], check=True, cwd=HERE)
    objects = {}
    for path in (tmp / "release/deps").glob("deposit_decision-*.deposit_decision.*.rcgu.o"):
        elf = ELFFile(BytesIO(path.read_bytes()))
        for section in elf.iter_sections():
            if not section.name.startswith(".text."):
                continue
            name = section.name[6:]
            if not any(k in name for k in ("6decide17h", "12first_member", "15first_validator",
                                            "drop_in_place", "11insert_vote", "10dying_next")):
                continue
            rows = []
            rela = elf.get_section_by_name(".rela" + section.name)
            if rela:
                symbols = elf.get_section(rela["sh_link"])
                for rel in rela.iter_relocations():
                    sym = symbols.get_symbol(rel["r_info_sym"])
                    require(sym["st_value"] == 0, "nonzero symbol offset")
                    target = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
                    rows.append(dict(offset=rel["r_offset"], kind=rel["r_info_type"],
                                     addend=rel["r_addend"], width=4, symbol=target))
            require(name not in objects, "duplicate object definition")
            objects[name] = section.data(), rows
    return objects


def destination(code, start, off):
    return start + off + 4 + struct.unpack_from("<i", code, off)[0]


def validate(code, body, rows, symbols):
    require(len(code) == len(body) == END - START, "FDE extent")
    require([r["offset"] for r in rows] == list(EDGES), "incorrect RELA offsets")
    for row in rows:
        off = row["offset"]
        target = EDGES[off]
        indirect = target in (FREE, PANIC)
        require(row["symbol"] == symbols[target], "wrong source symbol")
        require((row["kind"], row["width"], row["addend"]) == (9 if indirect else 4, 4, -4),
                "incorrect RELA type, width or addend")
        require(body[off:off+4] == bytes(4), "placed operand")
        opcode = b"\xff\x15" if indirect else b"\xe8"
        require(body[off-len(opcode):off] == opcode, "call encoding")
        require(destination(code, START, off) == target, "redirected call")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    return result


def controls(code, body, rows, symbols):
    def reject(candidate, source, fields):
        try:
            validate(candidate, source, fields, symbols)
        except ValueError:
            return
        raise AssertionError("corruption accepted")

    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] ^= 1
        reject(code, changed, rows)
    for i, row in enumerate(rows):
        reject(code, body, rows[:i] + rows[i+1:])
        off = row["offset"]
        dest = EDGES[off]
        other = {FREE: PANIC, PANIC: FREE, MEMBERS: VALIDATORS, VALIDATORS: MEMBERS}.get(dest, START)
        shifted = bytearray(code)
        struct.pack_into("<i", shifted, off, other - START - off - 4)
        reject(shifted, body, rows)
        for change in (dict(symbol=symbols.get(other, "decide")), dict(addend=-3)):
            reject(code, body, rows[:i] + [dict(row, **change)] + rows[i+1:])


def audit(raw, objects):
    def unique(part):
        name, = [name for name in objects if part in name]
        return name

    def iterator(caller):
        name, = {r["symbol"] for r in objects[unique(caller)][1] if "10dying_next" in r["symbol"]}
        require(name in objects, "missing iterator")
        return name

    symbols = {
        0x368D380: unique("11insert_vote17h"),
        FREE: "_rjem_sdallocx",
        VALIDATORS: iterator("15first_validator"),
        MEMBERS: iterator("12first_member"),
        0x3F1C650: unique("Voters$LT$$u5b$u8$u3b$$u20$20$u5d"),
        UNWIND: "_Unwind_Resume",
        PANIC: "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup",
    }
    require(symbols[VALIDATORS] != symbols[MEMBERS], "aliased iterators")
    elf = ELFFile(BytesIO(raw))
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}

    def read(va, size, section=".text"):
        sec = elf.get_section_by_name(section)
        off = va - sec["sh_addr"]
        require(0 <= off <= sec["sh_size"] - size, "outside " + section)
        index = sec["sh_offset"] + off
        return raw[index:index+size]

    for start, end in [(START, END), (0x44D6400, 0x44D667C), (0x368D380, 0x368E2DD),
                       (VALIDATORS, 0x39114CA), (MEMBERS, 0x390988A), (0x3F1C650, 0x3F1C6FB)]:
        require(bounds[start] == end, "FDE boundary")
    callers = {}
    for site in (0x44D65D7, 0x44D660B):
        call = read(site, 5)
        require(call[0] == 0xE8 and destination(call, site, 1) == START, "deposit caller")
        callers[hex(site)] = call.hex()
    # Internal BTree node allocations distinguish otherwise similar iterators.
    for site, size in [(0x391121A, 0x1D0), (0x39095DA, 0x148)]:
        require(read(site, 5) == b"\xbe" + struct.pack("<I", size), "tree node layout")
    cleanup = read(0x3F1C6E6, 5)
    require(cleanup[0] == 0xE8 and destination(cleanup, 0x3F1C6E6, 1) == MEMBERS, "member cleanup")
    got = {FREE: 0x635DE30, PANIC: 0x1680CAB}
    dyn = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    for slot, function in got.items():
        read(slot, 8, ".got")
        require(function in bounds and [(i, a) for v, i, a in dyn if v == slot] == [(8, function)],
                "unexpected RELATIVE slot")
    stub = read(UNWIND, 6, ".plt")
    slot = destination(stub, UNWIND, 2)
    require(stub[:2] == b"\xff\x25" and slot == 0x64EE178, "unwind stub")
    read(slot, 8, ".got.plt")
    jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
    require(jump["r_info_type"] == 7 and jump["r_addend"] == 0 and
            elf.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume",
            "unwind JUMP_SLOT")

    name = unique("6decide17h")
    body, rows = objects[name]
    code = read(START, END - START)
    result = validate(code, body, rows, symbols)
    controls(code, body, rows, symbols)
    for row in rows:
        row["target_va"] = hex(EDGES[row["offset"]])
    record = dict(start=START, end=END, symbol=name, source_offset=0, source_body_sha256=digest(body),
                  target_sha256=digest(code), comparison=result, relocations=rows)
    return body, dict(sha256=SHA, callers=callers, got={hex(k): hex(v) for k,v in got.items()},
                      unwind_slot=hex(slot), records=[record])


def registry_check(report, before):
    hits = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"
            and w["start"] < END and START < w["end"]]
    if before:
        require(not hits, "already covered")
    else:
        w, = hits
        rec = report["records"][0]
        packet = HERE.relative_to(ROOT).as_posix()
        require((w["start"], w["end"]) == (START, END) and w["component"] == "bridge"
                and not w.get("dependency") and w["source"]["path"] == packet + "/body.bin"
                and w["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"]
                and w["relocations"] == dict(path=packet + "/records.json",
                                             pointer=["records", 0, "relocations"]), "registry drift")
    print("Registry overlaps", len(hits), "before" if before else "after", "registration")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--before", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    print(HERE.name, "node115", SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            builds.append(build(Path(tmp)))
    require(builds[0] == builds[1], "two clean builds disagree")
    body, report = audit(raw, builds[0])
    report["compiler"] = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    registry_check(report, args.before)
    for path, content in [(HERE / "body.bin", body),
                          (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print(report["compiler"], "two clean offline locked builds agree")
    c = report["records"][0]["comparison"]
    print(hex(START), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
          f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA")
    print("Rejected 682 flips, 8 omissions, 8 redirects, 8 symbol substitutions, 8 addend changes")


if __name__ == "__main__":
    main()
