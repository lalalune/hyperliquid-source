"""Replay complete REVM ThinLTO sections and their #115 references, statically."""
from pathlib import Path
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-hyper-config-map')
from check import SHA, compare, digest, frames, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
BUILD = Path("work/revm-features")
RUN, LOAD, INCR, MLOAD, BAL, OTHER = 0x3879d20, 0x2668560, 0x299c4f0, 0x2997410, 0x2990e40, 0x2990f10
ROLES = {RUN: ("run", 1826), LOAD: ("load_accounts", 1203), INCR: ("incr_balance", 479),
         MLOAD: ("mload", 312), BAL: ("selfbalance", 199)}
CALLS = {RUN: [0x4320bbf], LOAD: [0x29a1fb4], INCR: [0x2965ef6, 0x29660eb, 0x29a4a2d, 0x29a4c1a]}


def references(elf, a, body, fields, code):
    out = []
    for r in fields:
        i, k, sym = r["offset"], r["kind"], r["symbol"]
        assert k in (2, 4, 9, 23)
        value = struct.unpack_from('<i', body, i)[0] - r["addend"]
        if k == 23:
            assert a == LOAD and "PER_HASHER_NONDETERMINISM" in sym and value == -1400
            # The optional catalogue tls_offset checker covers cmp/lea and panic cleanup.
            # Foldhash uses local-exec MOV, so verify both full forms here.
            prefix = bytes.fromhex("64488b0425" if i in (277, 529) else "6448890425")
            assert r["addend"] == 0 and i in (277, 298, 529, 567)
            assert code[i-5:i+4] == prefix+bytes(4)
            assert body[i-5:i+4] == prefix+struct.pack("<i", -1400)
            out.append(dict(r, fs_displacement=value))
            continue
        base = a+i+value
        edge = dict(r, base=hex(base))
        dest = base
        if k == 9:
            if base not in slots:
                assert sym == "memcpy"
                out.append(edge)
                continue
            dest = slots[base]
            edge["relative"] = hex(dest)
        if dest in frames:
            edge["callee_end"] = frames[dest]["end"]
        elif k == 2 and sym.startswith("anon.") and dest in slots:
            n, line, col = struct.unpack("<QII", read(dest+8, 16))
            if 4 <= n < 200 and read(slots[dest], n).endswith(b".rs"):
                edge["location"] = [read(slots[dest], n).decode().split("z_vendor/")[-1], line, col]
        elif k == 2 and sym.startswith("anon."):
            symbols = elf.get_section_by_name(".symtab").get_symbol_by_name(sym)
            if symbols and isinstance(symbols[0]["st_shndx"], int):
                s = symbols[0]
                sec = elf.get_section(s["st_shndx"])
                p, n = s["st_value"], s["st_size"]
                if n and not elf.get_section_by_name(".rela"+sec.name):
                    data = sec.data()[p:p+n]
                    edge["literal"] = dict(size=n, sha256=digest(data), equal=read(dest, n)==data)
        elif k == 2 and sym.startswith(".rodata."):
            sec = elf.get_section_by_name(sym)
            if not elf.get_section_by_name(".rela"+sym):
                assert read(dest, sec.data_size) == sec.data()
                edge["switch"] = sec.data().hex()
            else:
                offsets = []
                for x in relocations(elf, sym):
                    j = x["offset"]
                    assert x["kind"] == 2 and j == 4*len(offsets)
                    off = struct.unpack("<i", read(dest+j, 4))[0] + dest-a
                    assert 0 <= off < len(body) and off == x["addend"]-j
                    offsets.append(off)
                assert sec.data_size == len(offsets)*4
                edge["cases"] = offsets
        out.append(edge)
    return out


def unwind(elf, section, frame):
    refs = {x["offset"]:x["symbol"] for x in relocations(elf, ".eh_frame")}
    pos, = [i for i, name in refs.items() if name == section]
    eh = elf.get_section_by_name(".eh_frame").data()
    f = frame["fde"]
    target = read(f, int.from_bytes(read(f, 4), "little")+4, ".eh_frame")
    assert struct.unpack_from("<I", eh, pos+4)[0] == frame["end"]-frame["start"]
    aug = eh[pos+8]
    assert aug == target[16] == (4 if frame["lsda"] else 0)
    cfi = eh[pos+9+aug:pos-4+struct.unpack_from("<I", eh, pos-8)[0]]
    assert cfi.rstrip(b"\0") == target[17+aug:].rstrip(b"\0")
    lsda = b""
    if aug:
        sec = elf.get_section_by_name(refs[pos+9])
        assert not elf.get_section_by_name(".rela"+sec.name)
        lsda = sec.data()
        assert read(frame["lsda"], len(lsda)) == lsda
    return dict(object_cfi=cfi.hex(), target_cfi=target[17+aug:].hex(), lsda=lsda.hex())


def candidates(mode, wave):
    glob = ("w7_evm_alloy_revm_crypto-*.w7_evm_alloy_revm_crypto.*rcgu.o" if wave else
            "hl_i3929_ra_bin-*.hl_i3929_ra_lib-*.rcgu.o.rcgu.o")
    folder = BUILD / (("wave-" if wave else "") + mode) / "release/deps"
    found = {a: [] for a in ROLES if (a == LOAD) == wave}
    for path in sorted(folder.glob(glob)):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                for a in found:
                    role, n = ROLES[a]
                    if sym["st_size"] != n or role+"17h" not in sym.name or "revm_" not in sym.name:
                        continue
                    sec, code, fields = text(elf, sym)
                    target = read(a, n, ".text")
                    result = compare(code, target, fields)
                    row = dict(symbol=sym.name, source_body_sha256=digest(code), relocations=fields, **result)
                    if mode in ("a", "b") and result["relocation_qualified"]:
                        row["relocations"] = references(elf, a, target, fields, code)
                        row.update(unwind(elf, sec, frames[a]))
                    found[a].append((row, code))
    for values in found.values():
        assert values, (mode, wave)
        values.sort(key=lambda x: (len(x[0]["non_relocation_difference_offsets"]), x[0]["symbol"]))
    return found


def crosscheck(rows, wave):
    """Follow exact object symbol names for direct compiler helper and literal evidence."""
    needs = {}
    for r in rows:
        if (r["start"] == LOAD) != wave:
            continue
        for field in r["relocations"]:
            if "callee_end" in field or (field["symbol"].startswith("anon.") and "location" not in field):
                needs.setdefault(field["symbol"].removeprefix(".text."), []).append(field)
    prefix = "w7_evm_alloy_revm_crypto-" if wave else "hl_i3929_ra_bin-"
    for path in sorted((BUILD/("wave-a" if wave else "a")/"release/deps").glob(prefix+"*.rcgu.o")):
        if not any(n in path.name for n in (".revm_", ".hl_i3929_ra_lib", ".w7_evm_alloy_revm_crypto", ".hashbrown", ".foldhash")):
            continue
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                n = sym["st_size"]
                if not n or sym.name not in needs or not isinstance(sym["st_shndx"], int):
                    continue
                for field in needs[sym.name]:
                    addr = int(field.get("relative", field["base"]), 16)
                    if "callee_end" in field:
                        _, code, rels = text(elf, sym)
                        m = field["callee_end"]-addr
                        target = read(addr, m, ".text")
                        helper = dict(source_bytes=n, target_bytes=m, relocations=rels,
                                      source_sha256=digest(code), target_sha256=digest(target))
                        if n == m:
                            helper.update(compare(code, target, rels))
                        assert field.setdefault("helper", helper) == helper
                    else:
                        sec = elf.get_section(sym["st_shndx"])
                        if elf.get_section_by_name(".rela"+sec.name):
                            continue
                        off = sym["st_value"]
                        data = sec.data()[off:off+n]
                        literal = dict(size=n, sha256=digest(data), equal=read(addr, n)==data)
                        assert field.setdefault("literal", literal) == literal


def main():
    with (BUILD/"layout.o").open("rb") as stream:
        elf = ELFFile(stream)
        layout = {k: struct.unpack("<12Q", elf.get_section_by_name(".rodata."+k).data())
                  for k in ("BY_VALUE", "BORROWED")}
    print(layout)
    assert layout["BORROWED"][2:9] == (0x268, 0x270, 0x388, 0x396, 0x398, 0x3a0, 0x3b8)
    build = {}
    for mode in ("a", "b", "two", "norand", "value"):
        build[mode] = candidates(mode, False)
        if mode in ("a", "b", "two"):
            build[mode].update(candidates(mode, True))
    assert build["a"] == build["b"]
    rows, bodies = [], bytearray()
    for a, (role, n) in ROLES.items():
        frame = frames[a]
        assert frame["end"] == a+n
        target = read(a, n, ".text")
        best, code = build["a"][a][0]
        assert best["relocation_qualified"]
        aliases = [r["symbol"] for r, b in build["a"][a] if b == code]
        assert all(b == code for r, b in build["a"][a] if r["relocation_qualified"])
        flipped = bytes([target[0]^1])+target[1:]
        assert compare(code, flipped, best["relocations"])["non_relocation_difference_offsets"] == [0]
        shifted = compare(code, read(a+1, n, ".text"), best["relocations"])
        assert not shifted["relocation_qualified"]
        if a == LOAD:
            assert sum(x["kind"] == 23 for x in best["relocations"]) == 4
        for site in CALLS.get(a, []):
            assert read(site, 5, ".text") == b"\xe8"+struct.pack("<i", a-site-5)
        controls = {k:v[a][0][0] for k, v in build.items() if k not in ("a","b") and a in v}
        negative = "norand" if a == INCR else "two"
        assert not controls[negative]["relocation_qualified"]
        print(hex(a), role, n, best["raw_equal_bytes"], best["non_relocation_bytes"],
              len(best["relocations"]), "LSDA", len(best["lsda"])//2,
              {k:r["non_relocation_difference_offsets"] for k,r in controls.items()})
        rows.append(dict(start=a, end=a+n, frame=frame, role=role, source_offset=len(bodies),
                         aliases=aliases, target_body_sha256=digest(target), direct_calls=CALLS.get(a, []),
                         controls=controls, **best))
        bodies.extend(code)
    assert slots[0x6441210+8*0x51] == slots[0x6441f00+8*0x51] == MLOAD
    assert slots[0x6441210+8*0x47] == OTHER and slots[0x6441f00+8*0x47] == BAL
    assert frames[OTHER]["end"] == OTHER+199
    twin = read(OTHER, 199, ".text")
    refs = rows[-1]["relocations"]
    extra = compare(code, twin, refs)
    assert extra["relocation_qualified"] and len(refs) == 1 and refs[0]["offset"] == 72
    other_slot = OTHER+76+struct.unpack_from("<i", twin, 72)[0]
    assert hex(slots[other_slot]) != refs[0]["relative"]
    print("Excluded", hex(OTHER), hex(other_slot), hex(slots[other_slot]))
    for wave in (False, True):
        crosscheck(rows, wave)
    for r in rows:
        helpers = {x["base"]: x["helper"] for x in r["relocations"] if "helper" in x}
        literals = {x["base"]: x["literal"] for x in r["relocations"] if "literal" in x}
        print(r["role"], "helpers", {a:(h["source_bytes"],h["target_bytes"],h.get("relocation_qualified")) for a,h in helpers.items()},
              "literals", sum(v["equal"] for v in literals.values()), "of", len(literals))
    result = dict(target_sha256=SHA, layout=layout, records=rows, excluded=dict(
        frame=frames[OTHER], target_body_sha256=digest(twin), slot=other_slot, callee=slots[other_slot], **extra))
    for name, data in [("bodies.bin", bytes(bodies)), ("records.json", (json.dumps(result,indent=1)+"\n").encode())]:
        print(digest(data), name)
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == "__main__":
    main()
