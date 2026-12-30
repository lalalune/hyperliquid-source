"""Place the archive scan from native and prior stand-in compiler outputs for #115."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

from bindings import (END, PACKETS, START, binding, dyn, frame, frames, md,
                      peer_records, role)
from check import SHA, one, require, sha, word
from visitor import data, function, read

HERE = Path(__file__).resolve().parent
UPSTREAM = PACKETS / "RE-009-i3910-storage-dec24-range-scan"
TARGET_LEN = OBJ_LEN = END - START
NAME = "11BlockReader4scan17h"


def normalized_symbol(name):
    name = re.sub(r"\.llvm\.[0-9]+$", "", name)
    name = re.sub(r"17h[0-9a-f]{16}E$", "17h", name)
    return re.sub(r"^anon\.[0-9a-f]+\.[0-9]+$", "anon.Location", name)


def locate(deps, symbol):
    # Inspect the defining CGU, not a guessed string from the binary.
    for p in deps.glob("*.rcgu.o"):
        if symbol.encode() not in p.read_bytes() or p.read_bytes()[:4] != b"\x7fELF":
            continue
        with p.open("rb") as f:
            elf = ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for sym in tab.get_symbol_by_name(symbol) or ():
                if not isinstance(sym["st_shndx"], int):
                    continue
                sec = elf.get_section(sym["st_shndx"])
                r = one(elf.get_section_by_name(".rela" + sec.name).iter_relocations())
                require((sym["st_value"], r["r_offset"], r["r_info_type"], r["r_addend"])
                        == (0, 0, 1, 0), "source Location ABS64")
                file = tab.get_symbol(r["r_info_sym"])
                length = word(sec.data(), 8)
                i = file["st_value"]
                path = elf.get_section(file["st_shndx"]).data()[i:i+length]
                require(path.endswith(b"rocksdb-0.21.0/src/db_iterator.rs") and
                        sec.data() == struct.pack("<QQII", 0, len(path), 109, 51), "source Location")
                return "rocksdb-0.21.0/src/db_iterator.rs:109:51"
    raise ValueError("missing Location")


def extract(deps):
    objects, variants = [], {}
    for path in deps.glob("*node115_archive_block*.rcgu.o"):
        if NAME.encode() not in path.read_bytes() or path.read_bytes()[:4] != b"\x7fELF":
            continue
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int):
                    continue
                method = re.search(r"11BlockReader[0-9]+(scan_[a-z]+)17h", sym.name)
                if method:
                    code = elf.get_section(sym["st_shndx"]).data()
                    require(not sym["st_value"] and len(code) == sym["st_size"], "variant extent")
                    variants[method[1]] = dict(size=len(code), sha256=sha(code), raw=code.hex())
                if NAME in sym.name:
                    require(sym["st_size"] == OBJ_LEN and not sym["st_value"], "scan FUNC")
                    objects.append((path, sym.name))
    path, name = one(objects)
    # Read only the selected object for its FDE and same-section RELA records.
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(dir=deps.parent) as tmp:
        (Path(tmp) / path.name).symlink_to(path.resolve())
        raw, refs, fde, ls = function(tmp, name)
    with path.open("rb") as f:
        elf = ELFFile(f)
        eh = elf.get_section_by_name(".eh_frame").data()
        pos = eh.index(fde)
        c = pos + 4 - word(fde, 4)
        cie = eh[c:c+4+word(eh, c)]
        rels = elf.get_section_by_name(".rela.eh_frame")
        syms = elf.get_section(rels["sh_link"])
        ref = one(r for r in rels.iter_relocations() if r["r_offset"] == c + 19)
        require((syms.get_symbol(ref["r_info_sym"]).name, ref["r_info_type"], ref["r_addend"]) ==
                ("DW.ref.rust_eh_personality", 2, 0), "source personality")
    location = locate(deps, one(s for s, k, _ in refs.values() if k == 2))
    require(len(variants) == 7, "parser controls")
    return raw, dict(symbol=normalized_symbol(name), location=location, cie=cie.hex(),
                     variants=dict(sorted(variants.items())),
                     fde=fde.hex(), lsda=ls.hex(),
                     fields=[[o, normalized_symbol(s), k, a] for o, (s, k, a) in sorted(refs.items())])


def placement(raw, fields, base):
    copy = bytearray(raw)
    for r in fields:
        p = r["offset"]
        displacement = r["destination"] + r["addend"] - base - p
        struct.pack_into("<i", copy, p, displacement)
    return bytes(copy)


def instructions(raw):
    rows = {i.address: i for i in md.disasm(raw, 0)}
    require(sum(i.size for i in rows.values()) == len(raw), "complete disassembly")
    return rows


def call_table(ls, body):
    # The Rust LSDA uses no LPStart, a pcrel indirect type pointer table,
    # ULEB128 call-site fields and a cleanup / panic-in-cleanup action tail.
    require(ls[:5] == bytes.fromhex("ff9b5d0157") and
            ls[92:] == bytes.fromhex("7f00000000000000"), "LSDA header or action table")
    calls = [a for a, i in instructions(body).items() if i.mnemonic == "call"]
    p = 5

    def uleb():
        nonlocal p
        value = 0
        for shift in (0, 7):
            byte = ls[p]
            p += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("call-site value")

    table, prior_end = [], 0
    while p < 92:
        a, n, landing, action = (uleb() for _ in range(4))
        require(prior_end <= a < a + n <= len(body) and action in (0, 1), "call-site extent")
        region = [v for v in calls if a <= v < a+n]
        table.append([region, landing, action])
        prior_end = a+n
    require(p == 92 and len(table) == 15, "LSDA entries")
    return table


def references(code, fields, peers):
    # The resolver has no input for the subject's linked bytes or operands.
    encodings = {2: (b"\x48\x8d\x3d",), 4: (b"\xe8",), 9: (b"\xff\x15", b"\x48\x8b\x1d")}
    sites = {i.address+i.size-4: bytes(i.bytes[:-4]) for i in instructions(code).values()
             if i.size >= 5 and (i.imm_size == 4 or i.disp_size == 4)}
    refs, last, seen = [], 0, {}
    for off, sym, kind, add in fields:
        require(last <= off <= len(code)-4 and code[off:off+4] == bytes(4) and add == -4
                and sites.get(off) in encodings[kind], "invalid RELA field")
        name = role(sym, kind)
        dest, via = binding(name, kind, peers)
        require(seen.setdefault(name, dest) == dest, "inconsistent references")
        refs.append(dict(offset=off, type=kind, addend=add, role=name,
                         destination=dest, via=via))
        last = off+4
    require(len(refs) == 41, "RELA count")
    return refs


def prior_output(raw, refs, peers):
    # Read only the compiler metadata of the earlier stand-in. In particular
    # operand_data and destinations in that record do not participate.
    result = json.loads((UPSTREAM / "records.json").read_text(encoding="utf-8"))
    r = one(result["records"])
    other = (UPSTREAM / "bodies.bin").read_bytes()
    require(result["target"]["sha256"] == SHA and r["start"] == START and r["end"] == END
            and r["source_body_sha256"] == sha(other) and other == raw, "prior scan")
    require(all(x["width"] == 4 for x in r["relocations"]), "prior RELA width")
    fields = [(x["offset"], x["symbol"], x["kind"], x["addend"]) for x in r["relocations"]]
    independent = references(other, fields, peers)
    require(independent == refs, "prior and native bindings")
    return placement(other, independent, START)


def unwind(obj, raw, target, peers):
    va = frames[START]
    tf = frame(START)
    src = bytes.fromhex(obj["fde"])
    require(len(src) == len(tf) == 84 and word(tf, 12) == TARGET_LEN and
            src[16] == tf[16] == 4 and word(src, 8) == word(src, 17) == 0, "frame extent")
    c = va + 4 - word(tf, 4)
    cie = read(c, word(read(c, 4), 0) + 4)
    slot = c + 19 + word(cie, 19)
    require(cie[:19] + bytes(4) + cie[23:] == bytes.fromhex(obj["cie"]) and
            dyn[slot] == ("relative", peers["personality"]["start"]), "personality")
    require(src[:4] + src[12:17] + src[21:] == tf[:4] + tf[12:17] + tf[21:], "FDE and CFI")
    addr = va + 17 + word(tf, 17)
    a, b = bytes.fromhex(obj["lsda"]), read(addr, 100)
    require(a == b and read(addr+1, 100) != a, "exception bytes or shift")
    calls = call_table(a, raw)
    require(calls == call_table(b, target), "exception edges")
    return dict(fde_va=hex(va), fde=tf.hex(), cie_va=hex(c), personality_slot=hex(slot),
                lsda_va=hex(addr), lsda=b.hex(), matched_call_groups=calls)


def compare(placed, target):
    require(len(placed) == TARGET_LEN and placed == target, "placed body")


def controls(raw, obj, target, refs, peers, jumps):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("control accepted: " + fn.__name__)

    def mutate(b, i):
        return b[:i] + bytes([b[i] ^ 1]) + b[i+1:]

    reject(compare, target[:-1], target)
    for delta in (-1, 1):
        reject(compare, placement(raw, refs, START), read(START+delta, TARGET_LEN))
    for p in range(len(raw)):
        reject(compare, mutate(placement(raw, refs, START), p), target)
    for r in refs:
        wrong = [dict(f, destination=f["destination"]+1) if r == f else f for f in refs]
        reject(compare, placement(raw, wrong, START), target)
    for name in ("raw_drop", "options_drop", "location"):
        for alt in peers[name]["candidates"]:
            if alt == peers[name]["start"]:
                continue
            wrong = [dict(f, destination=alt) if f["role"] == name else f for f in refs]
            reject(compare, placement(raw, wrong, START), target)
    branches = instructions(raw)
    for off, _ in jumps:
        wrong = mutate(raw, off + branches[off].imm_offset)
        reject(compare, placement(wrong, refs, START), target)
    src, ls = bytes.fromhex(obj["fde"]), bytes.fromhex(obj["lsda"])
    reject(unwind, dict(obj, fde=mutate(src, src.index(bytes.fromhex("03860203"))+4).hex()),
           raw, target, peers)
    reject(unwind, dict(obj, lsda=mutate(ls, 7).hex()), raw, target, peers)
    print("rejected truncation, both shifts, 1484 bit flips, 41 field changes, 10 alternate")
    print("bindings, 46 branch retargetings, CFI advance and landing-pad changes")


def report(raw, obj):
    require(sha(data) == SHA and len(raw) == OBJ_LEN, "input")
    for name, info in obj["variants"].items():
        code = bytes.fromhex(info["raw"])
        require(len(code) == info["size"] and sha(code) == info["sha256"], "control body")
        require((code == raw) == (name == "scan_keep"), "parser control " + name)
    call = read(0x2b23327, 5)
    require(call[0] == 0xe8 and 0x2b2332c + word(call, 1) == START, "task xref")
    peers = peer_records()
    refs = references(raw, obj["fields"], peers)
    placed = placement(raw, refs, START)
    require(prior_output(raw, refs, peers) == placed, "stand-in placement")

    target = read(START, TARGET_LEN)
    compare(placed, target)
    masks = {x["offset"] + d for x in refs for d in range(4)}
    diffs = [i for i in range(TARGET_LEN) if raw[i] != target[i]]
    require(len(masks) == 164 and len(diffs) == 154 and set(diffs) <= masks,
            "non-relocation or raw mismatch")
    inst = instructions(placed)
    jumps = [[addr, i.operands[0].imm] for addr, i in inst.items() if i.mnemonic.startswith("j")]
    require(len(inst) == 326 and len(jumps) == 46 and all(to in inst for _, to in jumps),
            "instruction boundaries")
    exception = unwind(obj, raw, target, peers)
    controls(raw, obj, target, refs, peers, jumps)
    return placed, dict(node115_sha256=SHA, start=START, end=END, bytes=TARGET_LEN,
                        caller=0x2b23327, target_sha256=sha(target), source_sha256=sha(raw),
                        raw_equal=len(raw)-len(diffs), raw_difference_offsets=diffs,
                        field_bytes=len(masks), non_relocation_equal=TARGET_LEN-len(masks),
                        placed_equal_bytes=TARGET_LEN, placed_sha256=sha(placed),
                        prior_output_matches=True, instructions=len(inst), branches=jumps,
                        source=obj, peers=peers, unwind=exception, relocations=refs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    record = HERE / "comparison.json"
    body = HERE / "rebuilt.hex"
    bound = HERE / "placed.hex"
    if args.deps:
        raw, obj = extract(args.deps)
    else:
        require(not args.record, "record requires --deps")
        raw = bytes.fromhex(body.read_text(encoding="utf-8"))
        obj = json.loads(record.read_text(encoding="utf-8"))["source"]
    placed, result = report(raw, obj)
    for file, text in ((body, raw.hex()), (bound, placed.hex()), (record, json.dumps(result, indent=2))):
        if args.record:
            file.write_text(text + "\n", encoding="utf-8")
        require(file.read_text(encoding="utf-8") == text + "\n", "retained result " + file.name)
    print("RE-009 #3910 archive scan, Linux x86-64 #115", SHA)
    print("0x2698000..0x26985cc", TARGET_LEN, "bytes", result["target_sha256"])
    print("native and stand-in", len(raw), "bytes", result["source_sha256"])
    print("raw equal", result["raw_equal"], "field bytes", result["field_bytes"],
          "equal outside fields", result["non_relocation_equal"])
    print("placed equal", result["placed_equal_bytes"], "sha256", result["placed_sha256"])
    print("control sizes", {k: v["size"] for k, v in obj["variants"].items()})
    print("RELA destinations", len(result["relocations"]), "instructions", result["instructions"],
          "internal branch targets", len(result["branches"]))
    print("CIE and FDE agree after pointer resolution, LSDA identical, call groups",
          len(result["unwind"]["matched_call_groups"]))


if __name__ == "__main__":
    main()
