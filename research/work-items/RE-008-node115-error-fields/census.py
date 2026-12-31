"""RE-008 #3926. Compare four compact variant fields for node #115."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re008-error-fields-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def load(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def simple_frame(obj, name):
    sec = obj.get_section_by_name(".eh_frame")
    pc, = [r["r_offset"] for r, n in cert.relocations(obj, sec)
           if n == ".text."+name and r["r_info_type"] == 2 and r["r_addend"] == 0]
    data = sec.data()

    def record(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]

    return record(pc-4-struct.unpack_from("<I", data, pc-4)[0]), record(pc-8), b""


CALLER = 0x25fbb90
ESCAPE, RESERVE, PANIC, MSG, LOC = 0x25bf330, 0x231e050, 0x64df730, 0x5f2167, 0x6433ca0
ITEMS = {
    0x262c860: ("expected_ip", 453, (0x25fbf80,), 0x5f2450, 0x26a71c0),
    0x262cc50: ("broadcaster", 394, (0x25fd307,), 0x5f24a9, 0x26310e0),
    0x262ce10: ("node_ip", 356, (0x25fbf66,), 0x5f2449, 0x26a71c0),
    0x262cf80: ("raw_entry", 370, (0x25fbc6d, 0x25fbc8e), None, 0x274b890),
}
ROLES = {0x26a71c0: "NodeIp", 0x26310e0: "serialize_raw", 0x274b890: "Hardfork",
         ESCAPE: "format_escaped_str_contents", RESERVE: "do_reserve_and_handle",
         PANIC: "panicking5panic"}
PATH = b"serde_json/src/ser.rs"


def contents(obj, r):
    sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    sec = obj.get_section(sym["st_shndx"])
    i = sym["st_value"]
    return sec, sec.data()[i:i+(sym["st_size"] or sec["sh_size"])]


def symbols(folder):
    funcs = {}
    for path in sorted(folder.glob("errors.*.o")):
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_value"] == 0 and sec["sh_size"] == sym["st_size"], sym.name)
                funcs[sym.name] = obj, sec
    return funcs


def extract(folder):
    funcs = symbols(folder)
    enum, = [n for n in funcs if "ConsensusError$GT$9serialize" in n]
    parent, section = funcs[enum]
    links = list(cert.relocations(parent, section))

    def field(length):
        symbol, = [n for n, (_, sec) in funcs.items()
                   if "SerializeStructVariant$GT$15serialize_field" in n and sec["sh_size"] == length]
        return symbol

    if folder.name == "length":
        return funcs[field(384)][1].data()
    print(folder.name, "error writer", section["sh_size"], cert.sha(section.data()))
    check(section["sh_size"] == 10440, "parent extent")
    found, helpers = {}, {}
    for a, (key, size, _, literal, value) in ITEMS.items():
        symbol = field(size)
        edges = [j for j, (r, n) in enumerate(links)
                 if r["r_info_type"] == 4 and n.removeprefix(".text.") == symbol]
        check(len(edges) == len(ITEMS[a][2]), symbol)
        if not literal:
            check([contents(parent, links[j-1][0])[1] for j in edges] ==
                  [b"hardfork", b"expected"], "keys")
        print(key, "compiled call operands", [hex(links[j][0]["r_offset"]) for j in edges])
        obj, sec = funcs[symbol]
        body = sec.data()
        check(len(body) == size, (key, len(body)))
        order = ([literal] if literal else []) + [ESCAPE, value, MSG, LOC, PANIC]
        order += [RESERVE]*(5 if key == "expected_ip" else 4)
        rows, data = [], {}
        for dest, (r, label) in zip(order, cert.relocations(obj, sec), strict=True):
            kind = 9 if dest == PANIC else 4 if dest in ROLES else 2
            p = r["r_offset"]
            check(r["r_info_type"] == kind and r["r_addend"] == -4 and body[p:p+4] == bytes(4), label)
            if kind == 2:
                section, string = contents(obj, r)
                if dest == LOC:
                    (ptr, _), = cert.relocations(obj, section)
                    check(ptr["r_offset"] == 0 and ptr["r_info_type"] == 1 and ptr["r_addend"] >= 0, label)
                    length, = struct.unpack_from("<Q", string, 8)
                    start = ptr["r_addend"]
                    path = contents(obj, ptr)[1][start:start+length]
                    check(path.endswith(PATH) or path.endswith(b"serde_json-1.0.154/src/ser.rs"), path[-36:])
                    check(string == struct.pack("<QQII", 0, len(path), 747, 42), string)
                else:
                    data[dest] = string
            else:
                check(ROLES[dest] in label, label)
                if kind == 4:
                    ref = label.removeprefix(".text.")
                    owner, helper = funcs[ref]
                    nested = [(v["r_offset"], v["r_info_type"], v["r_addend"], n)
                              for v, n in cert.relocations(owner, helper)]
                    parts = ref, helper.data(), nested
                    check(helpers.setdefault(dest, parts) == parts, label)
            rows.append(dict(offset=p, width=4, type=kind, symbol=label, addend=-4, endpoint=hex(dest)))
        found[a] = symbol, body, rows, data, simple_frame(obj, symbol)
    return found, helpers


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "digest")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    relative = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if info == 8}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    check(relative[PANIC] == 0x1680e60 and relative[LOC] == 0x449ad3, "dynamic targets")
    check(read(LOC+8, 16) == struct.pack("<QII", 59, 747, 42) and
          read(relative[LOC], 59).endswith(PATH), "target panic location")
    print("Location", hex(LOC), read(LOC, 24).hex(), PATH, "panic", hex(relative[PANIC]))
    text = elf.get_section_by_name(".text")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    check(idx[CALLER]["end"] == 0x25fe526, "serializer FDE")
    parent = read(CALLER, 10646)
    ins = {i.address: i for i in md.disasm(parent, CALLER)}
    print(hex(CALLER), cert.sha(parent))
    for pc, addr, label in [(0x25fbc61, 0x459180, b"hardfork"), (0x25fbc7f, 0x459990, b"expected")]:
        check(ins[pc].mnemonic == "lea" and cert.destination(ins[pc].bytes, pc, 3) == addr and
              read(addr, 8) == label, label)
        print(hex(pc), ins[pc].bytes.hex(), label)
    found, helpers = extract(folder/"first")
    check((found, helpers) == extract(folder/"second"), "rebuild")
    records, bodies = [], bytearray()
    for a, (key, size, callers, literal, _) in ITEMS.items():
        name, body, rows, strings, frame = found[a]
        check(text["sh_addr"] <= a < a+size == idx[a]["end"] <= text["sh_addr"]+text["sh_size"], key)
        for pc in callers:
            code = ins[pc].bytes
            check(code[0] == 0xe8 and cert.destination(code, pc, 1) == a, hex(pc))
            print("call", hex(pc), code.hex(), hex(a))
        if literal:
            check(strings[literal] == key.encode(), key)
        check(strings[MSG] == b"internal error: entered unreachable code", "panic message")
        for address, value in strings.items():
            check(value == read(address, len(value)), value)
            print(hex(address), value)
        target, placed = read(a, size), bytearray(body)
        for row in rows:
            p, dest = row["offset"], int(row["endpoint"], 16)
            check(cert.destination(target, a, p) == dest, hex(a+p))
            struct.pack_into("<i", placed, p, dest-a-p-4)
            print("operand", hex(a+p), hex(dest), row["symbol"])
        stats = cert.byte_progress.compare(body, target, rows)
        check(stats["relocation_qualified"] and placed == target, key)
        print(key, hex(a), size, len(rows), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
              cert.sha(body), cert.sha(target))
        cert.verify_frame(a, frame, read, idx[a])
        check(placed != target[:-1] and placed != target+b"\xcc", "bounds")
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            check(placed != bad, i)
        records.append(dict(start=a, end=a+size, fde=idx[a], symbol=name, source_offset=len(bodies),
                            source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                            comparison=stats, relocations=rows))
        bodies.extend(body)
    for a, (symbol, code, rels) in sorted(helpers.items()):
        size = idx[a]["end"]-a
        ref = read(a, size)
        print("helper", hex(a), symbol, len(code), size, cert.sha(code), cert.sha(ref))
        if a in (RESERVE, ESCAPE):
            mask = set()
            for p, kind, addend, label in rels:
                check(kind in (2, 4, 9) and addend == -4, label)
                mask.update(range(p, p+4))
                print("nested", hex(p), label, hex(cert.destination(ref, a, p)))
            check(len(code) == size and all(i in mask or x == y for i, (x, y) in enumerate(zip(code, ref))), hex(a))
    wrong = extract(folder/"key")[0][0x262ce10]
    longer = extract(folder/"length")
    check(wrong[1] == found[0x262ce10][1] and wrong[3][0x5f2449] == b"node_ix", "key control")
    check(len(longer) == 384, "length control")
    print("key control", wrong[3][0x5f2449], "length control", len(longer), cert.sha(longer))
    report = dict(target_sha256=SHA, records=records)
    for file, blob in [("bodies.bin", bodies), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/file).write_bytes(blob)
        check((HERE/file).read_bytes() == blob, file)
    print("PASS", len(bodies), "mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, (a, r) in enumerate(zip(ITEMS, records, strict=True)):
        key, size, *_ = ITEMS[a]
        check((r["start"], r["end"]) == (a, a+size), "extent")
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="foundation",
                            dependency="vendored-crates", target="node115",
                            label=f"serde_json consensus error variant field {key} ({a:#x})",
                            start=a, end=a+size, target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=size, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 serde_json SerializeStructVariant",
                            boundary_basis="Complete #115 .text FDE with error serializer call and STT_FUNC",
                            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", ROOT/"research/work-items/RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
