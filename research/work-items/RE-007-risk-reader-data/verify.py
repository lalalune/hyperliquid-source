"""RE-007 #3916: follow data relocations in the five risk any_inner objects."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
import elftools

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

READERS = (
    ("reference-oracle-messagepack", 0x1b258c0, "ab", 4),
    ("oracle-dispatch", 0x1b2a7f0, "ab", 9),
    ("oracle-dispatch", 0x31d2240, "cd", 9),
    ("spot-clearinghouse-dispatch", 0x197a6c0, "ab", 14),
    ("spot-clearinghouse-dispatch", 0x31b5450, "cd", 14),
)
FMT = 0x5c4f180
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs"


def check_frame(compiled, target):
    for key in ("range", "cie", "personality", "cfa", "lsda", "types", "sites", "filters"):
        need(compiled[key] == target[key], "unwind " + key)


def method(directory, name, va, t, unwind, ptr):
    copies = []
    pattern = "probe.serde_core-*.rcgu.o" if va == FMT else "probe.probe.*rcgu.o"
    for path in directory.glob(pattern):
        with path.open("rb") as fd:
            obj = ELFFile(fd)
            for s in obj.get_section_by_name(".symtab").get_symbol_by_name(name) or []:
                if s["st_shndx"] == "SHN_UNDEF":
                    continue
                sec = obj.get_section(s["st_shndx"])
                need(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0
                     and s["st_size"] == len(sec.data()) == t.fde_extent(va), "method extent")
                reloc = obj.get_section_by_name(".rela" + sec.name)
                if va == FMT:
                    need(reloc is None, "unexpected Expected relocation")
                else:
                    (r,) = reloc.iter_relocations()
                    func = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                    need((r["r_offset"], r["r_info_type"], r["r_addend"]) == (15, 9, -4)
                         and "9Formatter3pad" in func.name and ptr[0x64df720] == 0x167fa70
                         and sec.data()[15:] == bytes(4), "Display GOT")
                copies.append((sec.data(), frame(path, name)))
    (code, cfi), = copies
    target = unwind.frame(va)
    placed = code if va == FMT else code[:15] + struct.pack("<i", 0x64df720-va-19)
    need(placed == t.read(va, len(code)), "method text")
    check_frame(cfi, target)
    return code, target["fde"], cfi["cfa"]


def reader(directory, row, t, ptr, unwind):
    va = row["start"]
    n = t.fde_extent(va)
    raw = t.read(va, n)
    need(va+n == row["end"] and elf.sha(raw) == row["target_body_sha256"], "FDE")
    hits = []
    for path in sorted(directory.glob("probe.probe.*rcgu.o")):
        with path.open("rb") as fd:
            obj = ELFFile(fd)
            for s in obj.get_section_by_name(".symtab").iter_symbols():
                if s["st_size"] == n and "9any_inner" in s.name and s["st_info"]["type"] == "STT_FUNC":
                    hits.append((path, s["st_shndx"], s.name))
    (path, index, symbol), = hits
    check_frame(frame(path, symbol), unwind.frame(va))
    with path.open("rb") as fd:
        obj = ELFFile(fd)
        syms = obj.get_section_by_name(".symtab")
        text = obj.get_section(index)
        code = text.data()
        need(len(code) == n and elf.sha(code) == row["source_body_sha256"], "object")
        placed = bytearray(code)
        data, edges, methods, table_uses = {}, [], [], []
        bindings, display, tables = {}, {}, {}

        def records(section):
            rel = obj.get_section_by_name(".rela" + section.name)
            return list(rel.iter_relocations()) if rel else []

        def save(addr, body):
            need(body and elf.rodata(t, addr, len(body)) == body, f"data {addr:#x} {body!r}")
            need(data.setdefault(addr, body) == body, "inconsistent data")

        for r, pin in zip(records(text), row["relocations"], strict=True):
            off, k, a = r["r_offset"], r["r_info_type"], r["r_addend"]
            base = int(pin["resolved"], 16)
            need((off, k, a, code[off:off+4]) ==
                 (pin["offset"], pin["kind"], pin["addend"], bytes(4)), "relocation")
            struct.pack_into("<i", placed, off, base+a-va-off)
            need(bindings.setdefault(r["r_info_sym"], base) == base, "alias")
            if k != 2:
                continue
            s = syms.get_symbol(r["r_info_sym"])
            if "core..fmt..Display" in s.name:
                if base not in display:
                    display[base] = method(directory, s.name, base, t, unwind, ptr)
                edges.append((va+off, base, "Display"))
                continue
            sec = obj.get_section(s["st_shndx"])
            if sec.name == ".rodata." + symbol:
                if base not in tables:
                    table = bytearray(sec.data())
                    rows = records(sec)
                    need(len(table) == 4*len(rows) and not any(table), "table")
                    for i, item in enumerate(rows):
                        target = syms.get_symbol(item["r_info_sym"])
                        need(target["st_shndx"] == index and target["st_value"] == 0 and
                             (item["r_info_type"], item["r_offset"]) == (2, 4*i), "table field")
                        struct.pack_into("<i", table, 4*i, va+item["r_addend"]-base-4*i)
                    need(table == elf.rodata(t, base, len(table)), "placed dispatch table")
                    tables[base] = (len(rows), elf.sha(table))
                table_uses.append((off, base+a+4))
                continue
            need(sec.name.startswith((".rodata", ".data.rel.ro")) and a == -4, "data PC32")
            start = s["st_value"]
            # LLVM constant-pool labels have zero size in a mergeable section.
            if s.name.startswith(".LCPI"):
                need(sec["sh_entsize"] == 8 and sec["sh_flags"] & 16, "f64 pool")
                size = 8
            else:
                size = s["st_size"] or len(sec.data())
            body = sec.data()[start:start+size]
            need(size == len(body), "section bounds")
            save(base, body)
            edges.append((va+off, base, "PC32"))
            if not sec.name.startswith(".data.rel.ro"):
                need(not records(sec), "unexpected literal pointer")
                continue
            (sub,) = records(sec)
            j = sub["r_offset"]-start
            child = syms.get_symbol(sub["r_info_sym"])
            add = sub["r_addend"]
            dest = ptr[base+j]
            need(sub["r_info_type"] == 1 and j in (0, 24) and body[j:j+8] == bytes(8),
                 "R_X86_64_64")
            edges.append((base+j, dest, "ABS64/RELATIVE"))
            if j == 24:
                need(dest == FMT and add == 0 and size == 32 and "8Expected3fmt" in child.name
                     and struct.unpack("<4Q", body) == (0, 16, 8, 0), "Expected")
                if not methods:
                    methods.append(method(directory, child.name, dest, t, unwind, ptr))
                continue
            count = struct.unpack_from("<Q", body, 8)[0]
            origin = obj.get_section(child["st_shndx"])
            pos = child["st_value"] + add
            value = origin.data()[pos:pos+count]
            need(origin.name.startswith(".rodata") and pos >= 0 and len(value) == count, "slice")
            if dest == 0x43ca47:
                need(value == PATH and size == 24, "decode path")
            save(dest, value)
        need(placed == raw and len(methods) == 1, "reader placement")
        expected = {a for base,b in data.items() for a in range(base, base+len(b)) if a in ptr}
        need(expected == {a for a, _, kind in edges if kind == "ABS64/RELATIVE"},
             "unaccounted dynamic pointers")
        (addr, thunk), = display.items()
        (table, summary), = tables.items()
        return data, edges, methods[0], (table, summary, table_uses), len(bindings), addr, thunk


def controls(t, units, pointers, ptr, uses):
    # Test each distinct file span, including zero placeholders before loading.
    for addr, body in units:
        raw = elf.rodata(t, addr, len(body))
        for shift in (-1, 1):
            need(elf.rodata(t, addr+shift, len(body)) != body, "shifted data")
        for i in range(len(body)):
            changed = bytearray(body)
            changed[i] ^= 1
            need(changed != raw, "mutated data")
    # A double occurrence of a literal does not license redirecting a reader.
    by_va = dict(units)
    aliases = 0
    for site, addr in uses:
        for other, body in units:
            if addr != other and body == by_va[addr]:
                aliases += 1
                actual, = struct.unpack("<i", t.read(site, 4))
                need(site+4+actual == addr and site+4+actual != other, "redirect")
    wrong = 0
    for slot, dest in pointers.items():
        for alt in set(pointers.values()) | {dest-1, dest+1}:
            if alt != dest:
                wrong += 1
                need(ptr[slot] != alt, "wrong RELATIVE")
    print("controls", sum(len(b) for _, b in units), "byte flips", 2*len(units),
          "shifts", aliases, "same-content redirects", wrong, "wrong dynamic addends")


def main(root):
    t, unwind = elf.Target(), uw.load_target()
    print("node #115", elf.TARGET_SHA256, "pyelftools", elftools.__version__)
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    all_bytes, pointers, units = {}, {}, set()
    pc32 = set()
    need(ptr[0x641cea8] == ptr[0x64624e8] == FMT, "shared method")
    print("path control", len(PATH), len(b"./src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs"))
    need(elf.rodata(t, 0x43ca47, len(PATH)) == PATH, "path bytes")
    for part, va, pair, fields in READERS:
        info = Path(f"research/work-items/RE-007-risk-{part}/records.json")
        row = json.loads(info.read_bytes())[hex(va)]
        directory = Path((root / (part+".dir")).read_text().strip())
        first, second = [reader(directory / variant, row, t, ptr, unwind) for variant in pair]
        need(first == second, "second compilation")
        data, edges, method_body, dispatch, symbols, addr, thunk = first
        code, fde, cfa = method_body
        f = unwind.frame(va)
        print(hex(va), row["end"]-va, row["source_body_sha256"], row["target_body_sha256"],
              symbols, "FDE", hex(f["fde"]), "LSDA", hex(f["lsda_va"]), len(f["sites"]))
        print("Expected::fmt", hex(FMT), hex(fde), code.hex(), cfa.hex())
        print("Display::fmt", hex(addr), hex(thunk[1]), thunk[0].hex(), thunk[2].hex(),
              "GOTPCREL +15 -> 0x64df720 -> 0x167fa70")
        table, (count, digest), sites = dispatch
        print("table", hex(table), count, digest, [(hex(a), hex(d)) for a,d in sites])
        uses = [e for e in edges if e[2] == "PC32"]
        inner = {e for e in edges if e[2] == "ABS64/RELATIVE"}
        # Seven pointer-bearing records, three pointees, two error templates,
        # one key per field and the f64 constant in the two Oracle variants.
        need(len(inner) == 7 and len(data) == fields + 12 + (fields == 9), "data object count")
        for a, b, kind in sorted(set(edges)):
            print(kind, hex(a), hex(b))
            if kind == "PC32":
                pc32.add((a, b))
            if kind == "ABS64/RELATIVE":
                need(pointers.setdefault(a, b) == b, "pointer split")
        for a, body in sorted(data.items()):
            print("data", hex(a), len(body), body.hex(), repr(body) if body.isascii() and b"\0" not in body else "-")
            units.add((a, body))
            for i, byte in enumerate(body):
                need(all_bytes.setdefault(a+i, byte) == byte, "overlap")
        print("references", len(uses), "objects", len(data), "pointer slots", len(inner))
    controls(t, units, pointers, ptr, pc32)
    print("unique", len(pc32), "uses", len({b for _, b in units}), "byte patterns", len(units), "spans", len(all_bytes), "bytes", len(pointers), "pointers")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
