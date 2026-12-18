"""Compare the deployment guard by branch destination. No aligned-window credit."""
from difflib import unified_diff
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
from census import DIGEST, FIELDS, VA, place, sha, symbols, word, sections

# Offsets of entry, switch cases, direct branch destinations and cleanup roots.
BLOCKS = {
    0: 0, 0x47: 0x47, 0x4f: 0x52, 0xa6: 0xa6, 0xae: 0x12d,
    0xb4: 0x133, 0xec: 0x16a, 0x100: 0x180, 0x144: 0x1bf,
    0x151: 0x1c9, 0x15b: 0x1d6, 0x177: 0x1ef,
    0x17c: 0x1f4, 0x191: 0xb1, 0x1f3: 0x117, 0x20c: 0x209,
    0x21a: 0x214, 0x2a5: 0x29f, 0x315: 0x30f, 0x323: 0x31d,
    0x333: 0x32d, 0x351: 0x34b, 0x357: 0x351, 0x35f: 0x35c, 0x367: 0x364,
}
# The target reloads the output pointer just before the success tag store.
# The object keeps the pointer in rbx throughout.

# Object operand, linked operand, kind, symbol fragment, expected destination.
LINKS = [
    (0x3a, 0x3a, 2, ".rodata.check", None),
    (0xa0, 0x9d, 4, "SpecFromIterNested", 0x5aca420),
    (0xeb, 0x1cb, 4, "9from_iter", VA),
    (0x13a, 0xbb, 9, "_rjem_malloc", 0x64df480),
    (0x17a, 0xfc, 9, "class_token", 0x64e4ec8),
    (0x19f, 0x123, 2, ".rodata.", 0x92a2ef),
    (0x1d0, 0x155, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x1eb, 0x16e, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x29b, 0x2a1, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x329, 0x32f, 9, "handle_alloc_error", 0x64df490),
    (0x345, 0x34b, 4, "drop_in_place", 0x50f0280),
    (0x34d, 0x353, 9, "panic_in_cleanup", 0x64df4c0),
    (0x360, 0x363, 4, "_Unwind_Resume", 0x63f0a50),
    (0x374, 0x375, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x37c, 0x37d, 4, "_Unwind_Resume", 0x63f0a50),
]


def listing(body, source):
    labels = {v: k for k, v in BLOCKS.items()} if source else dict(zip(BLOCKS, BLOCKS))
    if not source:
        labels[0x172] = 0x177
    refs = {link[0 if source else 1]: link[3] for link in LINKS}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    lines, branches = {}, {}
    end = 0
    for ins in md.disasm(body, 0):
        assert ins.address == end
        end += ins.size
        if ins.address in labels:
            key = labels[ins.address]
            lines.setdefault(key, [])
            branches.setdefault(key, [])
        arg = ins.op_str
        if ins.mnemonic.startswith("j"):
            if arg != "rcx":
                arg = hex(labels[ins.operands[0].imm])
            branches[key].append((ins.mnemonic, arg))
        if end-4 in refs and (ins.disp_size == 4 or ins.imm_size == 4):
            sym = refs.pop(end-4)
            if ins.disp_size == 4:
                assert ins.disp_offset == ins.size-4 and "[rip" in arg
                arg = arg[:arg.index("[rip")] + "[" + sym + "]"
            else:
                assert ins.mnemonic == "call" and ins.imm_offset == ins.size-4
                arg = sym
        lines[key].append(ins.mnemonic + " " + arg)
    assert end == len(body) and not refs and set(lines) == set(BLOCKS)
    return lines, branches


def details(path, calls, image):
    for f in path.glob("deploy.deploy.*.o"):
        with f.open("rb") as stream:
            e = ELFFile(stream)
            tab = e.get_section_by_name(".symtab")
            if e.get_section_by_name(".text.check"):
                table = e.get_section_by_name(".rela.rodata.check")
                offsets = []
                for i, r in enumerate(table.iter_relocations()):
                    assert (r["r_offset"], r["r_info_type"]) == (i*4, 2)
                    sym = tab.get_symbol(r["r_info_sym"])
                    assert e.get_section(sym["st_shndx"]).name == ".text.check"
                    offsets.append(r["r_addend"] - i*4)
                literal = e.get_section_by_name(calls[5]["symbol"]).data()
                assert literal == image[0x92a2ef:0x92a2ef+37]
            section = e.get_section_by_name(".text." + calls[1]["symbol"])
            if section:
                copy = section.data()
                assert len(copy) == 337
                rel = e.get_section_by_name(".rela" + section.name)
                rows = [dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                             symbol=tab.get_symbol(r["r_info_sym"]).name, addend=r["r_addend"])
                        for r in rel.iter_relocations()]
                fields = [(0x21, 9, "handle_error", 0x64df498, -4),
                          (0x3b, 9, "_rjem_malloc", 0x64df480, -4),
                          (0x54, 9, "_rjem_mallocx", 0x64df590, -4),
                          (0x14d, 9, "handle_error", 0x64df498, -4)]
                place(0x5aca420, copy, rows, fields, image[0x5ac9420:0x5ac9420+337])
    return offsets, dict(raw=copy.hex(), relocations=rows, placements=fields)


def display(image):
    table = 0x7d8c1c
    result = {}
    for tag, start, address, text in [
        (250, 0x46f05d1, 0x7dd2b3, b"Invalid token"),
        (340, 0x46f08fd, 0x7ddd36, b"Invalid input number"),
        (102, 0x46f2c8e, 0x445fbf, b"\x0bSpot asset \xc0\x11 is out of range.\x00"),
        (401, 0x46f0f17, 0x431c69, b"\x19Error deploying outcome: \xc0\x00"),
    ]:
        assert table + word(image, table+tag*4) == start
        code = image[start-4096:start-4096+55]
        if tag in (250, 340):
            assert code[:14].hex() == "488b3e488b4608488b4018488d35"
            assert code[18:29] == bytes([0xba, len(text)]) + bytes.fromhex("0000004883c438ffe0")
            field = 14
        else:
            assert code[:4].hex() == ("4883c708" if tag == 102 else "0f104708")
            field = code.index(b"\x48\x8d\x15") + 3
        assert start + field + 4 + word(code, field) == address
        assert image[address:address+len(text)] == text
        result[tag] = [start, code[:29 if field == 14 else field+4].hex(), address, text.hex()]
    return result


def landings(lsda):
    assert lsda[:5] == bytes.fromhex("ff9b290122")
    data = iter(lsda[5:39])

    def number():
        n = shift = 0
        while True:
            b = next(data)
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7

    rows = [[number(), number(), number(), next(data)] for _ in range(6)]
    assert not list(data)
    assert lsda[39:] == bytes.fromhex("7f0000000000000000")
    return rows


def references(target, va, table):
    for _, dst, _, _, address in LINKS:
        assert va + dst + 4 + word(target, dst) == (address or table)


def controls(target, va, table, branches):
    fields = [r[1] for r in LINKS]
    for off in fields + [0x61, 0x6d, 0x7a, 0xd6, 0x1dd]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            references(bad, va, table)
            assert listing(bad, False)[1] == branches
        except AssertionError:
            continue
        raise AssertionError(hex(off))
    return len(fields) + 5


def main():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == DIGEST
    old = json.loads((HERE / "census.json").read_bytes())
    assert old["target_sha256"] == DIGEST
    path = Path(sys.argv[1])
    functions = {name: rest for name, *rest in symbols(path)}
    body, calls, obj, lsda = functions["check"]
    assert len(body) == word(obj, 12) == 896
    pair, rows, _, _ = functions[calls[2]["symbol"]]
    assert pair == (HERE / "bodies.bin").read_bytes()
    place(VA, pair, rows, [(*r, -4) for r in FIELDS], image[VA-4096:VA-4096+450])
    cases, copy = details(path, calls, image)
    src, branches = listing(body, True)
    rela, = [s for s in sections(image) if s["name"] == ".rela.dyn"]
    slots = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30,
             0x64df4c0: 0x1680cab, 0x64e4ec8: 0x3c07600}
    assert slots == {p: a for p, k, a in struct.iter_unpack("<QQq",
                     image[rela["offset"]:rela["offset"]+rela["size"]]) if k == 8 and p in slots}
    source_sites = landings(lsda)
    records = []
    for va, table in [(0x55cd180, 0x927990), (0x55cd510, 0x9279d0)]:
        target = image[va-4096:va-4096+897]
        previous = old["caller_extent_mismatch"]["targets"][str(va)]
        assert sha(target) == previous["target_sha256"] and previous["fde"]["end"] == va+897
        linked = [table + i - va for i in struct.unpack_from("<9i", image, table)]
        assert [BLOCKS[i] for i in linked] == cases
        for row, (off, dst, kind, part, address) in zip(calls, LINKS, strict=True):
            assert (row["offset"], row["kind"], row["addend"]) == (off, kind, -4)
            assert part in row["symbol"] and word(body, off) == 0
        references(target, va, table)
        count = controls(target, va, table, branches)
        at = previous["fde"]["lsda"]
        linked_lsda = image[at:at+48]
        sites = landings(linked_lsda)
        ordered = [source_sites[i] for i in (0, 2, 1, 3, 4, 5)]
        for a, b in zip(sites, ordered, strict=True):
            assert a[3] == b[3]
            assert BLOCKS[a[2]] == b[2]
        for ix, field, landing in [(1, 0xfc, 0x357), (2, 0x1cb, 0x333), (4, 0x34b, 0x351)]:
            obj_off = next(o for o, d, *_ in LINKS if d == field)
            for row, call, pad in [(sites[ix], 0x10c if ix == 1 else field-1, landing),
                                   (ordered[ix], 0x18c if ix == 1 else obj_off-1, BLOCKS[landing])]:
                assert row[0] <= call < row[0] + row[1] and row[2] == pad
        dest, edges = listing(target, False)
        assert edges == branches
        diff = {hex(k): list(unified_diff(dest[k], src[k], n=0, lineterm="")) for k in BLOCKS
                if dest[k] != src[k]}
        assert len(diff) == 10
        records.append(dict(va=va, sha256=sha(target), table=table, cases=linked, differences=diff,
                            lsda=linked_lsda.hex(), call_sites=sites, mutations=count))
        print(hex(va), "896 vs 897, 9 cases, 15 references,", len(diff), "groups with residuals,", count, "corruptions rejected")
    data = dict(target_sha256=DIGEST, source_hex=body.hex(), source_sha256=sha(body),
                source_fde=obj.hex(), source_lsda=lsda.hex(), source_sites=source_sites, got=slots, source_cases=cases, calls=calls,
                links=LINKS, blocks=BLOCKS, branches=branches, targets=records, display=display(image),
                pair_relocations=rows, copy=copy)
    output = (json.dumps(data, indent=2)+"\n").encode()
    report = HERE / "guard.json"
    if sys.argv[2:] == ["--generate"]:
        report.write_bytes(output)
    assert report.read_bytes() == output
    print(DIGEST, "helper placements PASS, report", sha(output))


if __name__ == "__main__":
    main()
