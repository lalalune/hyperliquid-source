"""RE-008 #3926. Socket address in the incoming TCP stream record."""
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
WINDOW_PREFIX = "node115-re008-stream-socket-"
ENTRY, SIZE = 0x51148e0, 684
V6, V4, BUF, ERROR, ESC = 0x50d8d00, 0x50d8ce0, 0x64a0cc0, 0x64a19b0, 0x50a3510
COPY, RESERVE = 0x64df508, 0x5963a10
GOALS = [V6, BUF, 0x43b857, 0x64df6f0, V4, BUF, 0x43b857, 0x64df6f0, ESC,
         0x64c1f38, 0x64df570, 0x91c251, 0x64a1ee8, 0x64df730, RESERVE, RESERVE, RESERVE,
         0x91c311, ERROR, 0x64a0d20, 0x64df6a0, 0x91c311, ERROR, 0x64a0d08, 0x64df6a0]
SLOTS = {
    0x64df6f0: (0x1680500, "fmt5write"), 0x64df570: (0x16817e0, "slice_index_fail"),
    0x64df730: (0x1680e60, "panicking5panic"), 0x64df6a0: (0x1680c30, "unwrap_failed"),
    0x64e11c0: (0x1688810, "SocketAddrV6"), 0x64e11c8: (0x16884d0, "SocketAddrV4"),
    0x64e13d8: (0x946dcc, "3ser6ESCAPE"), 0x64e13e0: (0x946ecc, "HEX_DIGITS"),
    0x64df520: (0x1681da0, "panic_const_add_overflow"),
}
LOC = {0x64c1f38: (b"/src/format.rs", 15, 32), 0x64c1f68: (b"/src/format.rs", 22, 12),
       0x64a1ee8: (b"/src/ser.rs", 510, 42), 0x64a0d20: (b"/src/ser/impls.rs", 897, 13),
       0x64a0d08: (b"/src/ser/impls.rs", 878, 13)}
DATA = {0x43b857: b"\xc0\0", 0x91c251: b"internal error: entered unreachable code",
        0x91c311: b"called `Result::unwrap()` on an `Err` value", 0x91b2ae: b"Error"}
HELPERS = {
    V6: [0x64e11c0], V4: [0x64e11c8], 0x4fcd370: [0x91b2ae],
    0x5c4f330: [COPY, 0x64c1f68, 0x64df520], 0x50ed010: [COPY, 0x64c1f68, 0x64df520],
    0x50ed200: [BUF, 0x64df6f0],
    ESC: [0x64e13d8, 0x64e13e0, COPY, 0x64e13e0, RESERVE, RESERVE, 0x64e13e0, RESERVE, COPY, RESERVE],
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def functions(folder):
    result = {}
    for path in sorted(folder.glob("hl-*.o")):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in o.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                s = o.get_section(sym["st_shndx"])
                if s.name == ".text."+sym.name:
                    check(sym.name not in result and not sym["st_value"] and
                          s.data_size == sym["st_size"], sym.name)
                    result[sym.name] = o, s
    return result


def content(obj, r, extra=0):
    sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    check(isinstance(sym["st_shndx"], int), sym.name)
    sec = obj.get_section(sym["st_shndx"])
    off = sym["st_value"]+extra
    return sec, sec.data()[off:off+(sym["st_size"] or sec.data_size)]


def check_frame(o, name, idx, read):
    pc, = [r["r_offset"] for r, n in cert.relocations(o, o.get_section_by_name(".eh_frame"))
           if n == ".text."+name and r["r_info_type"] == 2 and r["r_addend"] == 0]
    data = o.get_section_by_name(".eh_frame").data()

    def record(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]

    cie = record(pc-4-struct.unpack_from("<I", data, pc-4)[0])
    cert.verify_frame(ENTRY, (cie, record(pc-8), b""), read, idx[ENTRY])


def replay(folder, read, idx, dyn):
    funcs = functions(folder)
    name, = [n for n, (_, s) in funcs.items() if "17serialize_element" in n and s.data_size == SIZE]
    check("SerializeTuple" in name, name)
    o, s = funcs[name]
    src = s.data()
    calls = []
    for caller, (obj, sec) in funcs.items():
        if "records3put" in caller:
            for ref, label in cert.relocations(obj, sec):
                if label.removeprefix(".text.") == name:
                    p = ref["r_offset"]
                    check(sec.data()[p-1] == 0xe8 and ref["r_info_type"] == 4, caller)
                    print("object user", caller, sec.data_size, hex(p-1), sec.data()[p+4:p+14].hex())
                    calls.append(caller)
    check(len(set(calls)) == 2, "two uses")
    check_frame(o, name, idx, read)
    names = {}
    tables = {}
    locs = {}

    def operands(a, key, goals):
        obj, sec = funcs[key]
        b = sec.data()
        check(a+len(b) == idx[a]["end"], (hex(a), len(b)))
        target = read(a, len(b))
        ins = list(md.disasm(target, a))
        check(sum(i.size for i in ins) == len(b), hex(a))
        sites = [i.address+i.size-4-a for i in ins if "rip" in i.op_str or i.mnemonic == "call"]
        links = []
        for p, dest, (r, sym) in zip(sites, goals, cert.relocations(obj, sec), strict=True):
            typ = 9 if dest in SLOTS or dest == COPY else 4 if dest in (ESC, RESERVE) else 2
            check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (p, typ, -4)
                  and b[p:p+4] == bytes(4), (p, sym))
            if typ == 9:
                check(("memcpy" if dest == COPY else SLOTS[dest][1]) in sym, sym)
            elif dest in (V4, V6, ESC, RESERVE):
                role = {ESC: "format_escaped_str_contents", RESERVE: "do_reserve_and_handle"}.get(dest, "Display")
                check(role in sym and names.setdefault(dest, sym) == sym, sym)
            elif dest in DATA:
                value = DATA[dest]
                check(content(obj, r)[1][:len(value)] == read(dest, len(value)) == value, sym)
            elif dest in LOC:
                suffix, line, col = LOC[dest]
                to, raw = locs.get(dest, (None, None))
                if to is None:
                    # The location may be exported by the serde_core codegen unit.
                    for to, _ in funcs.values():
                        found = to.get_section_by_name(sym) or to.get_section_by_name(".data.rel.ro."+sym)
                        if found is not None:
                            raw = found.data()
                            locs[dest] = to, raw
                            break
                    check(raw is not None, sym)
                    (ptr, _), = cert.relocations(to, found)
                    check((ptr["r_offset"], ptr["r_info_type"]) == (0, 1), sym)
                    path = content(to, ptr, ptr["r_addend"])[1][:int.from_bytes(raw[8:16], "little")]
                    addr = read(dest, 24)
                    other = read(dyn[dest], int.from_bytes(addr[8:16], "little"))
                    check(path.endswith(suffix) and other.endswith(suffix)
                          and raw[16:] == addr[16:] == struct.pack("<II", line, col), (path, other, sym))
                    print("location", hex(dest), suffix, line, col, len(path), len(other))
                check(to.get_section_by_name(sym) is not None or
                      to.get_section_by_name(".data.rel.ro."+sym) is not None, sym)
            else:
                check(dest in (BUF, ERROR), sym)
                tab, data = content(obj, r)
                slots = [0x5c4f330, 0x50ed010, 0x50ed200] if dest == BUF else [0x4fcd370]
                check(data == read(dest, 24+8*len(slots)) and tables.setdefault(dest, sym) == sym, sym)
                for i, ((v, label), va) in enumerate(zip(cert.relocations(obj, tab), slots, strict=True)):
                    off = 24+8*i
                    check((v["r_offset"], v["r_info_type"], v["r_addend"]) == (off, 1, 0)
                          and dyn[dest+off] == va and names.setdefault(va, label) == label, label)
                    print("method", hex(dest+off), hex(va), label)
            print("operand", hex(a+p), target[p:p+4].hex(), hex(dest), sym)
            links.append(dict(offset=p, type=typ, width=4, addend=-4, symbol=sym, endpoint=hex(dest)))

        def placed(ends):
            out = bytearray(b)
            for v, dest in zip(links, ends, strict=True):
                p = v["offset"]
                struct.pack_into("<i", out, p, dest-a-p-4)
            return out

        stats = cert.byte_progress.compare(b, target, links)
        linked = placed(goals)
        check(stats["relocation_qualified"] and linked == target, (hex(a), stats))
        print("placed", hex(a), len(b), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
              len(links), cert.sha(b), cert.sha(target))
        if a == ENTRY:
            for i in range(SIZE):
                bad = bytearray(target)
                bad[i] ^= 1
                check(linked != bad, i)
            for i in range(len(goals)):
                wrong = goals.copy()
                wrong[i] += 1
                check(placed(wrong) != target, i)
            for i, j in [(0, 4), (19, 23)]:
                wrong = goals.copy()
                wrong[i], wrong[j] = wrong[j], wrong[i]
                check(placed(wrong) != target, (i, j))
            check(linked != target[:-1] and linked != target+b"\xcc", "boundary")
        return dict(start=a, end=a+len(b), symbol=key, source_offset=0, fde=idx[a],
                    source_body_sha256=cert.sha(b), target_body_sha256=cert.sha(target),
                    comparison=stats, relocations=links)

    entry = operands(ENTRY, name, GOALS)
    for a, goals in HELPERS.items():
        operands(a, names[a].removeprefix(".text."), goals)
    return entry, src


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == cert.SHA, "wrong ELF")
    print("RE-008 #3926 Linux x86-64 node #115", cert.SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    check(text["sh_addr"] <= ENTRY < idx[ENTRY]["end"] == ENTRY+SIZE <= text["sh_addr"]+text.data_size, "text")

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    dyn = {a:v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    for slot, (dest, label) in SLOTS.items():
        check(dyn[slot] == dest, label)
        print("GOT", hex(slot), hex(dest), label)
    rel = elf.get_section_by_name(".rela.dyn")
    copy, = [r for r in rel.iter_relocations() if r["r_offset"] == COPY]
    check(copy["r_info_type"] == 6 and elf.get_section(rel["sh_link"]).get_symbol(copy["r_info_sym"]).name
          == "memcpy", "memcpy")
    for base, pc, dest in [(0x5a77350, 0x5a777dc, 0x4e3eed0), (0x4e3eed0, 0x4e3f05d, 0x50e5ae0),
                           (0x50e5ae0, 0x50e5cdf, ENTRY)]:
        ins = {i.address:i for i in md.disasm(read(base, idx[base]["end"]-base), base)}
        check(pc in ins and ins[pc].bytes[0] == 0xe8 and cert.destination(ins[pc].bytes, pc, 1) == dest,
              (hex(base), hex(pc)))
        print("edge", hex(base), hex(pc), hex(dest), read(pc-13, 28).hex())
    check(read(0x50e5cd3, 4) == bytes.fromhex("4983c740") and
          read(0x50e5ce4, 5) == bytes.fromhex("807c242001"), "address offset or result test")
    label = read(0x5a777ae, 7)
    check(label[:3] == bytes.fromhex("488d05") and
          read(cert.destination(label, 0x5a777ae, 3), 19) == b"Incoming tcp stream", "caller label")
    check(cert.destination(read(0x50e5c75, 6), 0x50e5c75, 2) == 0x64e4d08 and
          dyn[0x64e4d08] == 0x2eabb50, "hex slot")
    # Check the order independently of the earlier writer's opaque 80-byte transfer.
    expected = {
        0x5a777bd: ("mov", "qword ptr [rsp + 0x178], 0x13"),
        0x5a777d1: ("lea", "rdx, [rsp + 0x170]"),
        0x4e3eee1: ("mov", "r15, rdx"), 0x4e3f052: ("lea", "rdx, [rsp + 0x88]"),
        0x50e5aee: ("mov", "r15, rdx"), 0x50e5bc7: ("mov", "r13, qword ptr [r15 + 0x10]"),
        0x50e5bcb: ("mov", "rbp, qword ptr [r15 + 0x18]"),
        0x50e5c3c: ("lea", "rdx, [r15 + 0x20]"), 0x50e5c68: ("mov", "esi, 0x42"),
        0x50e5c6d: ("mov", "ecx, 0x20"), 0x50e5cdc: ("mov", "rsi, r15"),
        0x5114924: ("cmp", "word ptr [rsi], 1"), 0x511492e: ("add", "rsi, 4"),
        0x5114958: ("mov", "qword ptr [rsp + 0x18], 0x3a"), 0x51149c3: ("add", "rsi, 2"),
        0x51149e7: ("mov", "qword ptr [rsp + 0x48], 0x15"),
    }
    for i, (src, dst) in enumerate(zip([0x4e3ef0f, 0x4e3ef13, 0x4e3ef18, 0x4e3ef1d, 0x4e3ef42],
                                       [0x4e3ef22, 0x4e3ef2a, 0x4e3ef32, 0x4e3ef3a, 0x4e3ef47])):
        reg = "xmm"+str(i % 4)
        base = "r15" if i == 0 else f"r15 + {16*i:#x}"
        expected[src] = ("movups", f"{reg}, xmmword ptr [{base}]")
        expected[dst] = ("movups", f"xmmword ptr [rsp + {0x98+16*i:#x}], {reg}")
    for base in [0x5a77350, 0x4e3eed0, 0x50e5ae0, ENTRY]:
        for i in md.disasm(read(base, idx[base]["end"]-base), base):
            if i.address in expected:
                check(expected.pop(i.address) == (i.mnemonic, i.op_str), i.op_str)
                print("field", hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    check(not expected, "undecoded field")
    entry, blob = replay(folder/"first", read, idx, dyn)
    check((entry, blob) == replay(folder/"second", read, idx, dyn), "repeat")
    control = functions(folder/"control")
    check(not any("17serialize_element" in n and sec.data_size == SIZE for n, (_, sec) in control.items()),
          "unexpected single-user element")
    sizes = sorted(sec.data_size for n, (_, sec) in control.items() if "records3put" in n)
    check(sizes == [384, 2185], "single-user rows")
    print("control puts", sizes)
    census = json.dumps(dict(target_sha256=cert.SHA, records=[entry]), indent=2)+"\n"
    for name, payload in [("census.json", census.encode()), ("bodies.bin", blob)]:
        if write:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, name)
    print("PASS socket", SIZE, "bytes", len(GOALS), "fields")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    r, = records
    check((r["start"], r["end"]) == (ENTRY, ENTRY+SIZE), "extent")
    window = dict(id=WINDOW_PREFIX+format(ENTRY, "x"), component="foundation", dependency="vendored-crates",
                  target="node115", label="serde_json incoming stream socket tuple element (0x51148e0)",
                  start=ENTRY, end=ENTRY+SIZE, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=path, encoding="binary", offset=0, length=SIZE,
                              body_sha256=r["source_body_sha256"]),
                  source_kind="Rust 1.95.0 serde_json SerializeTuple::serialize_element",
                  boundary_basis="Complete #115 .text FDE with stream row call and Rust STT_FUNC",
                  evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    spec = importlib.util.spec_from_file_location(
        "cert", ROOT/"research/work-items/RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
