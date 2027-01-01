"""Static Linux x86-64 node #115. Compare Rust build artifacts only."""
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-007-risk-reference-oracle-bin")
from compare import canonical, label
from check import elf, frame, need, uw

SEED, REGISTER, INSERT, DEDUP = 0x3c41b70, 0x3c42130, 0x3c42880, 0x3d99870
FREE, CLEAN, RESUME, MEMMOVE = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64df568
ONCE, BUILTIN, OWNER, SORT = 0x64df9f0, 0x64fb8f0, 0x64e94f0, 0x64e8fe8
RESOLVER, SEARCH = 0x3c43150, 0x4556c50
# In instruction order, these are the addresses actually consumed.
# State and array references use positive PC32 addends on the same LazyLock.
REFS = {
    SEED: (0x64fd8f0, 0x64fbf30, OWNER, FREE, 0x3709ea0, FREE, 0x39077c0,
           0x3dc5230, DEDUP, 0x388d2e0, 0x456cc60, BUILTIN, 0x64fd8f0,
           0x646ea10, 0x646ea38, ONCE, 0x436de30, SORT, 0x3cfb430, CLEAN,
           0x3cf5140, CLEAN, 0x39344e0, RESUME, CLEAN),
    DEDUP: (FREE, FREE, 0x39077c0, FREE, FREE, 0x39077c0, MEMMOVE, RESUME),
    REGISTER: (FREE, 0x64df9f8, 0x64e4e60, 0x3d16b20, 0x3c42660, SEARCH,
               FREE, FREE, FREE, 0x3d08df0, FREE, FREE, RESUME),
    INSERT: (FREE, FREE, 0x39077c0, 0x3dc5230, 0x393dd50, SEARCH, 0x387e910,
             0x39344e0, 0x4549c40, 0x458ea60, FREE, FREE, FREE, 0x3709ea0,
             0x7c624d, 0x647dc88, 0x64df770, 0x39077c0, 0x64f01d8, 0x64f01c0,
             0x64f01d8, 0x63fe250, 0x63fe278, ONCE, 0x7c624d, 0x647dc88,
             0x64df770, FREE, 0x3d0fd00, CLEAN, 0x3f400d0, RESUME, CLEAN),
}
GOT = {FREE: 0x635de30, CLEAN: 0x1680cab, ONCE: 0x5c87d50,
       OWNER: 0x38b4cb0, SORT: 0x36e3ac0, 0x64e4e60: 0x43099f0,
       0x64df770: 0x1680bd0, 0x64e9658: SEED, 0x64e6b18: 0x469be20,
       0x64e6b20: INSERT, 0x64e6468: 0x421e9d0}
DYNS = {MEMMOVE: "memmove", 0x64df9f8: "bcmp"}
PINS = {0x64fd8f0: BUILTIN, 0x64fbf30: BUILTIN, 0x64f01d8: 0x64f01c0}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def at(t, start):
    return t.read(start, t.fde_extent(start))


def decoded(t, start):
    raw = at(t, start)
    code = list(MD.disasm(raw, start))
    need(sum(i.size for i in code) == len(raw), "incomplete disassembly")
    return code


def instructions(t, va):
    found = []
    for i in decoded(t, va):
        if "rip" in i.op_str:
            found.append((i.address-va+i.disp_offset, i.address+i.size+i.disp,
                          9 if i.mnemonic == "call" or i.address+i.size+i.disp in DYNS else 2))
        elif i.mnemonic == "call" and i.op_str.startswith("0x"):
            found.append((i.address-va+i.imm_offset, int(i.op_str, 16), 4))
    return found


def inspect_target(t):
    rel = t.secs[".rela.dyn"]
    links = {slot: dest for slot, kind, dest in struct.iter_unpack(
        "<QQq", elf.rodata(t, rel["addr"], rel["size"])) if kind == 8}
    for slot, dest in {**GOT, BUILTIN: 0x38dfb50, 0x64f01c0: 0x1568de0,
                       0x646ea28: 0x38df550, 0x646ea30: 0x38db280,
                       0x63fe268: 0x1568980, 0x63fe270: 0x155fd80}.items():
        need(links[slot] == dest, "RELATIVE")
        print("RELATIVE", hex(slot), hex(dest))
    for slot, target in [(0x646ea38, 0x44e31f), (0x63fe278, 0x44e31f),
                         (0x64768a8, 0x437df7), (0x6478258, 0x437df7),
                         (0x64768c0, 0x437df7), (0x646e428, 0x448ed3),
                         (0x647dc88, 0x4402cd)]:
        need(links[slot] == target, "Location file pointer")
        n, line, col = struct.unpack("<QII", elf.rodata(t, slot+8, 16))
        name = elf.rodata(t, target, n).decode()
        print("Location", hex(slot), name, line, col)
    need(elf.rodata(t, 0x7c624d, 20) == b"Out of bounds access", "entry panic")
    stub = elf.rodata(t, RESUME, 16)
    need(stub[:2] == bytes.fromhex("ff25") and
         RESUME+6+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178, "PLT")
    with elf.TARGET.open("rb") as stream:
        image = ELFFile(stream)
        for section, kind, anchors in [(".rela.plt", 7, {0x64ee178: "_Unwind_Resume"}),
                                        (".rela.dyn", 6, DYNS)]:
            sec = image.get_section_by_name(section)
            symtab = image.get_section(sec["sh_link"])
            actual = {r["r_offset"]: symtab.get_symbol(r["r_info_sym"]).name
                      for r in sec.iter_relocations() if r["r_offset"] in anchors
                      and r["r_info_type"] == kind and r["r_addend"] == 0}
            need(actual == anchors, "import binding")
            print(section, [(hex(k), v) for k, v in sorted(actual.items())])
    for lo, site, dst in [(0x447edf0, 0x447f01b, 0x64e9658),
                          (0x38b4700, 0x38b4796, 0x64e6b18),
                          (0x38b4700, 0x38b47f4, 0x64e6b20),
                          (0x446bf60, 0x446bf88, REGISTER),
                          (0x446bf60, 0x446c1dc, 0x646e428),
                          (0x3c42660, 0x3c426e4, 0x64e6468),
                          (0x3c42660, 0x3c42864, 0x64768a8),
                          (0x3c42660, 0x3c42871, 0x6478258),
                          (RESOLVER, 0x3c4317b, BUILTIN),
                          (RESOLVER, 0x3c4322c, SEARCH),
                          (RESOLVER, 0x3c432e7, 0x64768c0)]:
        ins, = [i for i in decoded(t, lo) if i.address == site]
        need(ins.mnemonic in ("call", "lea") and
             (site+ins.size+ins.disp if "rip" in ins.op_str else int(ins.op_str, 16)) == dst,
             "edge " + hex(site))
        print("edge", hex(lo), hex(site), ins.mnemonic, hex(dst), ins.bytes.hex())
    for va, refs in REFS.items():
        native = instructions(t, va)
        need(tuple(dst for _, dst, _ in native) == refs, "native operands")
        body = at(t, va)
        file_offset = t.text["offset"] + va - t.text["addr"]
        print("VA", hex(va), hex(va+len(body)), "file", hex(file_offset), "length",
              len(body), "instructions", len(decoded(t, va)), elf.sha(body))


def placed(code, rows, va, operands):
    output = bytearray(code)
    symbols = {}
    for field, (off, dest, kind) in zip(rows, operands, strict=True):
        symbol = field["symbol"]
        base = PINS.get(dest, dest)
        need((field["offset"], field["width"], field["kind"], field["addend"]) ==
             (off, 4, kind, dest-base-4) and code[off:off+4] == bytes(4), "object RELA")
        need(symbols.setdefault(symbol, base) == base, "symbol assigned different addresses")
        struct.pack_into("<i", output, off, base + field["addend"] - va - off)
    return bytes(output)


def controls(t, code, rows, va):
    ops = instructions(t, va)
    original = placed(code, rows, va, ops)
    mask = {n for r in rows for n in range(r["offset"], r["offset"]+4)}
    for off in range(len(code)):
        bad = bytearray(original)
        bad[off] ^= 1
        result = elf.bp.compare(code, bad, elf.strip(rows))
        need(result["relocation_qualified"] == (off in mask) and bad != original,
             "bit flip " + hex(va+off))
    for i, row in enumerate(rows):
        off = row["offset"]
        bad = bytearray(original)
        displacement, = struct.unpack_from("<i", bad, off)
        struct.pack_into("<i", bad, off, displacement+1)
        need(elf.bp.compare(code, bad, elf.strip(rows))["relocation_qualified"] and
             bad != original, "dest mutation")
        altered = [dict(r) for r in rows]
        altered[i]["addend"] += 1
        try:
            placed(code, altered, va, ops)
        except ValueError:
            continue
        raise ValueError("accepted changed addend")
    for delta in (-1, 1):
        need(t.read(va+delta, len(code)) != original, "boundary shift")
    print("rejected", len(code)-len(mask), "unmasked and", len(mask),
          "operand mutations,", len(rows), "destinations and addends, two shifts")


def build(path, name):
    # ThinLTO can emit duplicate private definitions in multiple
    # CGUs. Demand one definition for each selected compiler symbol.
    pool = {}
    objects = [*path.glob(name + "." + name + ".*rcgu.o"),
               *path.glob(name + ".libshared.*rcgu.o.rcgu.o")]
    for obj in sorted(objects):
        for sym, (body, rows) in elf.functions(obj.read_bytes()).items():
            pool.setdefault(sym, []).append((body, rows, obj))
    top, = [sym for sym in pool if f"{len(name)}{name}{len(name)}{name}17h" in sym]
    first, = pool[top]
    chosen = {top: first}
    for r in first[1]:
        key = r["symbol"].removeprefix(".text.")
        if key in pool:
            # A local .text.<name> section relocation selects this exact
            # object, even if an identically named section exists elsewhere.
            matches = pool[key]
            if r["symbol"].startswith(".text."):
                matches = [definition for definition in matches if definition[2] == first[2]]
            picked, = matches
            chosen[key] = picked
    return chosen


def compare_primary(t, node, a, b, symbol, va, dest):
    body, rows, obj = a[symbol]
    captured = at(t, va)
    need((body, rows) == b[symbol][:2], "two compilations")
    need(len(body) == len(captured), "complete extent")
    status = elf.bp.compare(body, captured, elf.strip(rows))
    need(status["relocation_qualified"] and
         placed(body, rows, va, instructions(t, va)) == captured, "placed caller")
    src = frame(obj, symbol)
    native = node.frame(va)
    need(src == frame(b[symbol][2], symbol), "second frame")
    for key in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        need(src[key] == native[key], "unwind difference " + key)
    print(hex(va), label(symbol), len(body), "raw", status["raw_equal_bytes"],
          "RELA", len(rows), "outside", status["equal_non_relocation_bytes"], "placed", len(body))
    print("FDE", hex(native["fde"]), "CIE", src["cie"].hex(), "CFA", src["cfa"].hex(),
          "personality", src["personality"])
    print("LSDA", hex(native["lsda_va"]), src["lsda"].hex(), "sites", src["sites"])
    print("source", body.hex())
    print("target", captured.hex())
    controls(t, body, rows, va)
    record = dict(start=va, end=va+len(body), symbol=symbol, source_offset=len(dest),
                  source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(captured),
                  relocations=elf.resolve([dict(r) for r in rows], captured, va),
                  fde=native["fde"], **status)
    dest.extend(body)
    return record


def initializer(t, caller):
    # Check the actual data and the RELA offsets through the diagnostic
    # string. The Once callbacks and initializer bodies remain separate.
    _, rows, path = caller
    obj = ELFFile(BytesIO(path.read_bytes()))
    result = []
    for index, dest, size, offsets in [(0, BUILTIN, 8200, (0,)), (13, 0x646ea10, 40, (24, 32)),
                                       (14, 0x646ea38, 24, (0,))]:
        sec = obj.get_section_by_name(rows[index]["symbol"])
        raw = sec.data()
        need(len(raw) == size and raw == elf.rodata(t, dest, size), "initializer data")
        rel = obj.get_section_by_name(".rela" + sec.name)
        fields = list(rel.iter_relocations())
        need(tuple(r["r_offset"] for r in fields) == offsets and
             all((r["r_info_type"], r["r_addend"]) == (1, 0) for r in fields), "data pointer")
        table = obj.get_section(rel["sh_link"])
        for r in fields:
            symbol = table.get_symbol(r["r_info_sym"])
            if dest == 0x646ea38:
                string = obj.get_section(symbol["st_shndx"]).data()
                n, line, column = struct.unpack_from("<QII", raw, 8)
                off = symbol["st_value"]
                need((n, line, column) == (76, 219, 20) and
                     string[off:off+n] == elf.rodata(t, 0x44e31f, n), "Once Location")
            elif dest == BUILTIN:
                need("7builtin17h" in symbol.name, "initializer symbol")
            else:
                need(obj.get_section(symbol["st_shndx"]).name.startswith(".text."), "Once vtable")
        print("data", hex(dest), size, offsets, elf.sha(raw))
        result.append(dict(start=dest, length=size, pointers=list(offsets), sha256=elf.sha(raw)))
    return result


def children(t, a, b, symbol, va):
    # Direct children reachable through the compiler fields, including misses.
    result = []
    for row, addr in zip(a[symbol][1], REFS[va], strict=True):
        if addr in (FREE, CLEAN, ONCE, RESUME) or row["kind"] == 2:
            continue
        target = GOT.get(addr, addr)
        symbol = row["symbol"].removeprefix(".text.")
        need(symbol in a, "missing child " + hex(target))
        src, rows, obj = a[symbol]
        need((src, rows) == b[symbol][:2], "helper differs between builds")
        raw = at(t, target)
        status = elf.bp.compare(src, raw, elf.strip(rows)) if len(src) == len(raw) else None
        exact = status and status["relocation_qualified"]
        gap = {0x38b4cb0: (357, 353), 0x39077c0: (958, 938), 0x388d2e0: (470, 462)}
        if target in gap:
            need((len(src), len(raw)) == gap[target], "known helper length gap")
        else:
            need(exact, "helper comparison")
        print("child", hex(target), label(symbol), len(src), len(raw), "match" if exact else "gap")
        print("source", src.hex())
        print("target", raw.hex())
        result.append(dict(start=target, symbol=symbol, source_bytes=len(src), target_bytes=len(raw),
                           source_sha256=elf.sha(src), target_sha256=elf.sha(raw),
                           fields=elf.resolve(rows, raw, target) if exact else rows, comparison=status))
    return result


def main(root, write):
    t = elf.Target()
    node = uw.load_target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0], "capstone", cs.__version__,
          "pyelftools", elftools.__version__)
    inspect_target(t)
    a, b, bad = (build(root/k, "seed") for k in ("a", "b", "negative"))
    seed, = [s for s in a if "4seed4seed17h" in s]
    dedup = a[seed][1][8]["symbol"].removeprefix(".text.")
    need("dedup_by" in dedup, "dedup symbol")
    payload = bytearray()
    records = [compare_primary(t, node, a, b, sym, va, payload) for sym, va in
               [(seed, SEED), (dedup, DEDUP)]]
    data = initializer(t, a[seed])
    need(data == initializer(t, b[seed]), "second initializer")
    helpers = children(t, a, b, seed, SEED)
    need(len(helpers) == 12, "helper count")
    nseed, = [s for s in bad if "4seed4seed17h" in s]
    ndup = bad[nseed][1][8]["symbol"].removeprefix(".text.")
    alt, fields, _ = bad[ndup]
    need(bad[nseed][0] == a[seed][0] and len(alt) == 929, "value-only swap control")
    print("negative value-only swap, same seed caller, dedup", len(alt), "vs", t.fde_extent(DEDUP))
    print("source", alt.hex())
    report = dict(target="node115", sha256=elf.TARGET_SHA256, records=records, children=helpers, data=data,
                  negative=dict(symbol=ndup, bytes=len(alt), sha256=elf.sha(alt), fields=fields))
    for name, data in [("bodies.bin", payload), ("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE/name
        if write:
            path.write_bytes(data)
        saved = path.read_bytes()
        if name == "records.json":
            need(canonical(json.loads(saved)) == canonical(report), "replay report")
        else:
            need(saved == data, "replay bodies")
        print(name, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
