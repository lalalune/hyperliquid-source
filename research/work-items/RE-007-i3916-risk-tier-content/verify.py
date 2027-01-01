#!/usr/bin/env python3
"""RE-007 #3916. Check node 115's two RawMarginTier Content constructors."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
         "--bin", "risk-tier-content", "--", "-Csymbol-mangling-version=v0",
         "-Csave-temps", "-Clinker=true", "-Cllvm-args=-inline-threshold=175"]
JSON, RMP = 0x2897830, 0x2897D20
EXTENTS = {JSON: 0x28979B2, RMP: 0x2897EC3}
CALLERS = {JSON: (0x2509C80, 0x2509F9C, 0x2509D81), RMP: (0x250D540, 0x250D89C, 0x250D642)}
ERRORS = {JSON: "10serde_json5error5Error", RMP: "9rmp_serde6encode5Error"}
FIELDS = {JSON: (0x25111F0, 0x250F8A0), RMP: (0x2514C00, 0x25149E0)}
OFFSETS = {
    JSON: [24, 49, 83, 99, 115, 131, 190, 225, 287, 298, 306, 333, 368, 376, 382],
    RMP: [24, 54, 84, 107, 135, 158, 254, 290, 321, 334, 342, 365, 401, 409, 415],
}
GOT = {
    0x64DF480: (0x6355830, "_rjem_malloc"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF498: (0x141E264, "5alloc7raw_vec12handle_error"),
    0x64DF4C0: (0x1680CAB, "4core9panicking16panic_in_cleanup"),
}
NAMES = {0x5FF6CF: b"RawMarginTier", 0x5FF6DC: b"lowerBound", 0x5FF6E6: b"maxLeverage"}
UNWIND = 0x63F0A50
DROP, CLEAN = 0x230CA40, 0x2933C50


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target",
                   CARGO_INCREMENTAL="0", RUSTFLAGS="")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        run = subprocess.run(BUILD, cwd=HERE, env=env, capture_output=True, text=True)
        check(run.returncode == 0, run.stderr)
        found, literals, aliases = {}, {}, {}
        for path in Path(tmp, "target/release/deps").glob("risk_tier_content-*.risk_tier_content.*.rcgu.o"):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                syms = elf.get_section_by_name(".symtab")
                for sym in syms.iter_symbols():
                    if not sym["st_size"]:
                        continue
                    idx = sym["st_shndx"]
                    sec = elf.get_section(idx)
                    if sym.name.startswith("anon.") and sec.name.startswith(".rodata"):
                        pos = sym["st_value"]
                        value = sec.data()[pos:pos+sym["st_size"]]
                        check(literals.setdefault(sym.name, value) == value, "ambiguous data")
                    cleanup = "13drop_in_place" in sym.name and "7content15SerializeStruct" in sym.name
                    if not cleanup and ("13RawMarginTier" not in sym.name or "17ContentSerializer" not in sym.name):
                        continue
                    va, = (a for a, err in ERRORS.items() if err in sym.name)
                    body = sec.data()
                    if cleanup:
                        check(va not in aliases, "duplicate cleanup")
                        aliases[va] = (path.name, idx, sym.name)
                        va = CLEAN
                    check((cleanup or (va not in found and "9Serialize9serialize" in sym.name)) and
                          sym["st_value"] == 0 and sym["st_size"] == len(body), "symbol")
                    rels = []
                    for table in elf.iter_sections():
                        if table["sh_type"] != "SHT_RELA" or table["sh_info"] != idx:
                            continue
                        for r in table.iter_relocations():
                            dest = elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
                            check(dest["st_value"] == 0, "interior operand")
                            rels.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                             width=4, addend=r["r_addend"], symbol=dest.name))
                    found[va] = sym.name, body, rels
        check(aliases.keys() == EXTENTS.keys() and aliases[JSON][:2] == aliases[RMP][:2],
              "expected same object and section for both drop symbols")
        for _, _, rs in (found[JSON], found[RMP]):
            check(rs[9]["symbol"] in {v[2] for v in aliases.values()}, "cleanup alias")
        check(found.keys() == {*EXTENTS, CLEAN}, "missing instance")
        return found, {r["symbol"]: literals[r["symbol"]] for _, _, rs in found.values()
                       for r in rs if r["kind"] == 2}


def target():
    node = ROOT / "artifacts/node/115/hl-node"
    data = node.read_bytes()
    check(sha(data) == SHA, "target identity")
    secs = {s["name"]: s for s in sections(data)}
    fdes = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}

    def read(section, va, size):
        s = secs[section]
        delta = va - s["address"]
        check(0 <= delta <= s["size"] - size, f"{va:#x} outside {section}")
        pos = s["offset"] + delta
        return data[pos:pos + size]

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def instructions(start, end):
        check(fdes[start] == end, "FDE extent")
        insns = list(decoder.disasm(read(".text", start, end-start), start))
        check(sum(i.size for i in insns) == end-start, "short decode")
        return {i.address: i for i in insns}

    for va, (start, end, site) in CALLERS.items():
        ins = instructions(start, end)[site]
        check(ins.mnemonic == "call" and ins.operands[0].type == capstone.CS_OP_IMM
              and ins.operands[0].imm == va, "incoming call")
        print(f"caller {start:#x} {site:#x} {ins.bytes.hex()} -> {va:#x}")
        row = instructions(va, EXTENTS[va])
        offsets = [i.address - va + i.size - 4 for i in row.values() if
                   i.mnemonic == "call" or "rip" in i.op_str]
        check(offsets == OFFSETS[va], "instruction sites")
    for start, end, sites in [
        (0x25111F0, 0x251130F, [0x251124C]),
        (0x250F8A0, 0x250FA9A, [0x250F8FA, 0x250F94E]),
        (0x2514C00, 0x2514D2F, [0x2514C5F]),
        (0x25149E0, 0x2514BFA, [0x2514A43, 0x2514A99]),
    ]:
        code = instructions(start, end)
        for site in sites:
            ins = code[site]
            dest = site + ins.size + ins.disp
            value = b"Unvalidated" if site == sites[-1] else b"MaxLeverage"
            check(ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP
                  and read(".rodata", dest, len(value)) == value, "wrapper")
            print(f"field {start:#x} {site:#x} -> {dest:#x}", value)
    for site, raw in [(0x2511204, "4c8b21"), (0x250F8B5, "0fb601"),
                      (0x2514C19, "4d8b28"), (0x25149FA, "410fb600")]:
        check(read(".text", site, len(raw)//2).hex() == raw, "field width")
    check(fdes[DROP] == 0x230CE2D and fdes[CLEAN] == 0x2933D10, "cleanup FDE")
    for va, name in NAMES.items():
        check(read(".rodata", va, len(name)) == name, "target literal")
    dyn = secs[".rela.dyn"]
    slots = {}
    for va, info, addend in struct.iter_unpack("<QQq", read(".rela.dyn", dyn["address"], dyn["size"])):
        if va in GOT:
            read(".got", va, 8)
            check(info == 8 and va not in slots and addend in fdes, "GOT RELATIVE")
            slots[va] = addend
            print(f"GOT {va:#x} -> FDE {addend:#x}")
    stub = read(".plt", UNWIND, 6)
    check(stub[:2] == b"\xff\x25" and UNWIND + 6 + struct.unpack("<i", stub[2:])[0]
          == 0x64EE178, "unwind stub")
    with node.open("rb") as stream:
        elf = ELFFile(stream)
        plt = elf.get_section_by_name(".rela.plt")
        jump, = (r for r in plt.iter_relocations() if r["r_offset"] == 0x64EE178)
        check(jump["r_info_type"] == 7 and
              elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name
              == "_Unwind_Resume", "unwind import")
    print("PLT 0x63f0a50 -> 0x64ee178 JUMP_SLOT _Unwind_Resume")
    return {va: read(".text", va, end-va) for va, end in {**EXTENTS, CLEAN: 0x2933D10}.items()}, slots


def compare(va, original, body, rels, literals, slots):
    check(len(body) == len(original) == EXTENTS.get(va, 0x2933D10) - va, "extent")
    lower, leverage = FIELDS.get(va, (None, None))
    destinations = [0x64DF480, 0x5FF6CF, 0x5FF6DC, lower, 0x5FF6E6, leverage,
                    DROP, 0x64DF4A0, 0x64DF498, CLEAN, 0x64DF4C0, DROP, 0x64DF4A0,
                    UNWIND, 0x64DF4C0]
    offsets = OFFSETS.get(va)
    if va == CLEAN:
        offsets = [46, 92, 142, 174, 182, 188]
        destinations = [DROP, 0x64DF4A0, DROP, 0x64DF4A0, UNWIND, 0x64DF4C0]
    check(len(rels) == len(destinations), "RELA count")
    fields = set()
    for pos, r, dest in zip(offsets, rels, destinations):
        kind = 2 if dest in NAMES else 9 if dest in GOT else 4
        check((r["offset"], r["kind"], r["width"], r["addend"]) == (pos, kind, 4, -4),
              "RELA shape")
        check(body[pos:pos+4] == bytes(4), "placed operand")
        actual = va + pos + 4 + struct.unpack_from("<i", original, pos)[0]
        check(actual == dest, f"destination +{pos}")
        sym = r["symbol"]
        if dest in NAMES:
            check(literals.get(sym) == NAMES[dest], "literal")
        elif dest in GOT:
            pointee, expected = GOT[dest]
            check(slots[dest] == pointee and sym.endswith(expected), "GOT binding")
        elif dest in (lower, leverage):
            arg = "11UnvalidatedyE" if dest == lower else "11MaxLeverageE"
            check(all(k in sym for k in ("15SerializeStruct", ERRORS[va],
                  "15serialize_field", "11Unvalidated", arg)), "field binding")
        elif dest == DROP:
            check("13drop_in_place" in sym and "7content7ContentE" in sym, "content drop")
        elif dest == CLEAN:
            check("13drop_in_place" in sym and "7content15SerializeStruct" in sym
                  and any(err in sym for err in ERRORS.values()), "struct cleanup")
        else:
            check(dest == UNWIND and sym == "_Unwind_Resume", "unwind")
        fields.update(range(pos, pos+4))
    check(all(x == y for i, (x, y) in enumerate(zip(body, original)) if i not in fields),
          "instruction")
    return destinations


def controls(va, target, body, rels, literals, slots):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    def reject(label, t=target, b=body, rs=rels, names=literals, got=slots):
        try:
            compare(va, t, b, rs, names, got)
        except ValueError as exc:
            print("rejected", label, "-", exc)
            return
        raise ValueError(f"accepted {label}")

    reject("changed opcode", b=flip(body, 0))
    reject("truncated", b=body[:-1])
    reject("placed operand", b=flip(body, 24))
    reject("missing RELA", rs=rels[:-1])
    reject("swapped field symbol", rs=rels[:3] + [dict(rels[3], symbol=rels[5]["symbol"])] + rels[4:])
    for name in literals:
        reject("changed literal", names={**literals, name: flip(literals[name], 0)})
    for slot in slots:
        reject(hex(slot), got={**slots, slot: slots[slot]+1})
    for pos in OFFSETS[va]:
        reject(f"+{pos}", t=flip(target, pos))
    twin = bytearray(target)
    pos = OFFSETS[va][3]
    struct.pack_into("<i", twin, pos, FIELDS[va][1] - (va + pos + 4))
    reject("different field FDE", t=twin)


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, version, "Python", sys.version.split()[0],
          "pyelftools", elftools.__version__, "Capstone", capstone.__version__)
    targets, slots = target()
    print("two fresh builds:", " ".join(BUILD))
    found, literals = build()
    check((found, literals) == build(), "nondeterministic")
    packet = HERE.relative_to(ROOT).as_posix()
    _, cleanup, cleanup_rels = found[CLEAN]
    compare(CLEAN, targets[CLEAN], cleanup, cleanup_rels, literals, slots)
    print("Both cleanup names share one section, 168/168 outside six checked operands.")
    print("uncredited cleanup", cleanup.hex(), targets[CLEAN].hex())
    rows, records, blob = [], {}, b""
    for va, end in EXTENTS.items():
        symbol, body, rels = found[va]
        t = targets[va]
        dests = compare(va, t, body, rels, literals, slots)
        controls(va, t, body, rels, literals, slots)
        raw = sum(a == b for a, b in zip(t, body))
        n = len(body) - len(rels)*4
        print(hex(va), "unlinked", body.hex())
        print(hex(va), "target  ", t.hex())
        print(f"raw {raw}/{len(body)}, non-relocation {n}/{n}, destinations 15/15")
        key = hex(va)
        codec = "serde_json" if va == JSON else "rmp-serde"
        records[key] = dict(start=va, end=end, symbol=symbol, target_body_sha256=sha(t),
                            source_body_sha256=sha(body), raw_equal_bytes=raw, non_reloc_diffs=0,
                            relocations=rels, destinations=dests, caller=CALLERS[va][2])
        rows.append(dict(id=f"node115-risk-tier-content-{va:x}", component="risk", target="node115",
                         label=f"RawMarginTier Content serializer with {codec} error ({va:#x})",
                         start=va, end=end, target_body_sha256=sha(t),
                         source_kind="first-party clean-room rebuild",
                         boundary_basis="Complete #115 .eh_frame FDE, two rustc 1.95.0 builds, 15 verified operands",
                         evidence=packet + "/records.json",
                         source=dict(path=packet + "/bodies.bin", encoding="binary", offset=len(blob),
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=packet + "/records.json", pointer=["windows", key, "relocations"])))
        blob += body
    record = dict(target_sha256=SHA, windows=records, got=slots,
                  literals={s: v.decode() for s, v in sorted(literals.items())})
    evidence = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
    windows = json.loads((ROOT / "research/byte-windows/fp-risk.json").read_text())["windows"]
    for file, value in [("records.json", evidence), ("bodies.bin", blob)]:
        check((HERE / file).read_bytes() == value, file)
        check(pins[packet + "/" + file] == sha(value), "evidence pin")
    check(all(windows.count(row) == 1 for row in rows), "registry")
    subprocess.run([sys.executable, "tools/byte_window_overlaps.py"], cwd=ROOT, check=True)
    print("registry and overlaps OK")


if __name__ == "__main__":
    main()
