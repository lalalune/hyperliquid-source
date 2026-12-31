"""RE-008 #3926. Compare the rolling writers selected by six record producers."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re008-clocked-record-"
# symbol, incoming record bytes, enclosing FDE, call, JSON put, caller text
WRITERS = {
    0x4e3dfb0: ("latency", 32, 0x5a71d90, 0x5a71e10, 0x50e89d0, {}),
    0x4e3e440: ("narrow", 32, 0x595ec00, 0x595f1f4, 0x50e4860, {}),
    0x4e3e650: ("wide", 88, 0x5a77350, 0x5a77eb9, 0x50e55f0, {0x5a77e55: b"Received rpc request"}),
    0x4e3eed0: ("left", 80, 0x5a77350, 0x5a777dc, 0x50e5ae0, {0x5a777ae: b"Incoming tcp stream"}),
    0x4e3f320: ("medium", 64, 0x4faf9c0, 0x4fafc80, 0x50e3570, {
        0x4fafc2a: b"Rpc store size stats", 0x4fafc3f: b"tx_hash_to_tx", 0x4fafc59: b"block_hash_to_signed_block"}),
    0x4e40220: ("right", 80, 0x59f73d0, 0x59f8b0e, 0x50e7170, {0x59f8add: b"Peer timed out"}),
}
SIZES = dict(zip(WRITERS, (630, 522, 573, 561, 548, 561)))
PUT = 0x50e4860
SIZES[PUT] = 1026
TREE, MAP, PAIR = 0x5246190, 0x4e4ea10, 0x4e4f740
FREE, RESUME = 0x64df4a0, 0x63f0a50
ROW = [0x64df480, 0x4fcd860, 0x4fcd860, FREE, FREE, 0x50f0580, FREE, 0x64e4d08,
       0x50a3510, 0x14c37f0] + 7*[0x5963a10] + [0x14cac50, 0x64df498, FREE, RESUME]


def load(packet, name):
    path = ROOT/"research/work-items"/("RE-008-node115-"+packet)/name
    spec = importlib.util.spec_from_file_location(packet, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def check(ok, why):
    if not ok:
        raise ValueError(why)


def replay(folder, read, idx, dyn):
    funcs = row.functions(folder)
    # LLVM folds identical file accessors into aliases within a codegen unit.
    for path in folder.glob("probe.probe.*.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and "5Liner4file17" in sym.name and sym.name not in funcs:
                sec = obj.get_section(sym["st_shndx"])
                check(not sym["st_value"] and sym["st_info"]["type"] == "STT_FUNC" and
                      "5Liner4file17" in sec.name and sec.data_size == sym["st_size"], sym.name)
                funcs[sym.name] = obj, sec
    slots = {**event.SLOTS, **row.SLOTS, 0x64e4d08: 0x2eabb50,
             0x64e13d8: 0x946dcc, 0x64e13e0: 0x946ecc}
    check(slots.items() <= dyn.items(), "GOT")
    print("GOT", [(hex(k), hex(v)) for k, v in sorted(slots.items())])
    roles = {**row.STEM, **{d: stem for d, stem in event.EDGES.values()},
             TREE: "BTreeMap", MAP: "drop_in_place$LT$probe..L1Map",
             PAIR: "Stamp$C$probe..L1Map", 0x64e4d08: "7records3hex",
             0x64e13d8: "3ser6ESCAPE", 0x64e13e0: "HEX_DIGITS"}
    for _, _, _, _, dest, _ in WRITERS.values():
        roles[dest] = "records3put"
    rows, blob, helpers = [], bytearray(), {}

    def compare(a, name, goals, register=True):
        obj, s = funcs[name]
        b = s.data()
        check(idx[a]["end"] == a+len(b) and (not register or SIZES[a] == len(b)), hex(a))
        target = read(a, len(b))
        ins = list(md.disasm(target, a))
        check(sum(i.size for i in ins) == len(b), "decode")
        fields = [i.address+i.size-4-a for i in ins if i.mnemonic == "call" or "rip" in i.op_str
                  or (i.mnemonic == "jmp" and i.op_str.startswith("0x") and int(i.op_str, 16) == TREE)]
        links = []
        for p, dest, (r, label) in zip(fields, goals, cert.relocations(obj, s), strict=True):
            k = 9 if dest in slots or dest == row.COPY else 4
            check(roles[dest] in label and r["r_info_type"] == k and r["r_addend"] == -4
                  and r["r_offset"] == p and b[p:p+4] == bytes(4), (hex(a), label))
            links.append(dict(offset=p, width=4, symbol=label, type=k, addend=-4, endpoint=hex(dest)))
            print("operand", hex(a+p), target[p:p+4].hex(), hex(dest), label)
            if k == 4 and dest != RESUME:
                key = label.removeprefix(".text.")
                helpers.setdefault(dest, set()).add(key)

        def placed(goals):
            out = bytearray(b)
            for link, dest in zip(links, goals, strict=True):
                p = link["offset"]
                struct.pack_into("<i", out, p, dest-a-p-4)
            return out

        stats = cert.byte_progress.compare(b, target, links)
        linked = placed(goals)
        check(stats["relocation_qualified"] and linked == target, hex(a))
        print("placed", hex(a), len(b), len(ins), "raw", stats["raw_equal_bytes"],
              "fixed", stats["equal_non_relocation_bytes"], len(links), cert.sha(b), cert.sha(target))
        if register:
            cert.verify_frame(a, cert.frame_records(obj, name), read, idx[a])
            check(linked != target[:-1] and linked != target+b"\xcc", "bounds")
            for j in range(len(b)):
                bad = bytearray(target)
                bad[j] ^= 1
                check(bad != linked, j)
            if a in (0x4e3eed0, 0x4e40220):
                wrong = list(goals)
                wrong[5] = 0x50e7170 if a == 0x4e3eed0 else 0x50e5ae0
                check(placed(wrong) != target, "wrong twin row")
                print("rejected row swap", hex(wrong[5]))
            rows.append(dict(start=a, end=a+len(b), symbol=name, fde=idx[a], source_offset=len(blob),
                             source_body_sha256=cert.sha(b), target_body_sha256=cert.sha(target),
                             comparison=stats, relocations=links))
            blob.extend(b)

    for a, (name, size, parent, pc, put, strings) in WRITERS.items():
        instructions = {i.address:i for i in md.disasm(read(parent, idx[parent]["end"]-parent), parent)}
        call = instructions[pc]
        check(call.bytes[0] == 0xe8 and cert.destination(call.bytes, pc, 1) == a, pc)
        print("incoming", hex(parent), hex(pc), call.bytes.hex(), hex(a), name, size)
        first = next(i for i in instructions if i >= pc-128)
        print("producer suffix", hex(first), read(first, pc+5-first).hex())
        for site, literal in strings.items():
            ins = instructions[site]
            dest = cert.destination(ins.bytes, site, ins.size-4)
            check(ins.mnemonic == "lea" and "rip" in ins.op_str and read(dest, len(literal)) == literal, site)
            store = instructions[site+ins.size]
            length = instructions[store.address+store.size]
            check(store.mnemonic == length.mnemonic == "mov" and
                  store.op_str.endswith(", "+ins.op_str.split(",")[0]) and
                  int(length.op_str.split(", ")[1], 0) == len(literal), "label slice")
            print("caller string", hex(site), hex(dest), literal)
        edges = [0x64e0990, 0x64e0f80, FREE, 0x64e0020, 0x4e507b0, put,
                 0x64e0f88, 0x14c3950, 0x1533e80, 0x14c4d00]
        edges.extend([TREE, FREE, MAP, PAIR, RESUME, 0x64df4c0] if name == "latency" else [RESUME])
        compare(a, name, edges)
    check(funcs["left"][1].data() == funcs["right"][1].data(), "same unplaced code")
    check(len({next(iter(helpers[x[4]])) for x in WRITERS.values()}) == len(WRITERS), "distinct puts")
    for a in (MAP, PAIR, PUT):
        name, = helpers[a]
        compare(a, name, ROW if a == PUT else [TREE, FREE], a == PUT)
    check(len(helpers[TREE]) == 1, "tree calls")
    escape, = helpers[0x50a3510]
    compare(0x50a3510, escape, [0x64e13d8, 0x64e13e0, row.COPY, 0x64e13e0, 0x5963a10,
                               0x5963a10, 0x64e13e0, 0x5963a10, row.COPY, 0x5963a10], False)
    archive = folder/"libserde_json.rlib"
    tables = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, member])))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            for slot, n in ((0x64e13d8, 256), (0x64e13e0, 16)):
                if roles[slot] in sym.name and sym["st_size"] == n:
                    off = sym["st_value"]
                    b = obj.get_section(sym["st_shndx"]).data()[off:off+n]
                    check(b == read(slots[slot], n), sym.name)
                    tables[slot] = cert.sha(b)
    check(len(tables) == 2, "escape and hex tables")
    print("escape tables", sorted((hex(k), v) for k, v in tables.items()))
    for a, names in sorted(helpers.items()):
        for name in sorted(names):
            obj, sec = funcs[name]
            b = sec.data()
            t = read(a, idx[a]["end"]-a)
            miss = "-"
            if len(t) == len(b):
                skip = {p for r, _ in cert.relocations(obj, sec) for p in range(r["r_offset"], r["r_offset"]+4)}
                miss = sum(x != y and i not in skip for i, (x, y) in enumerate(zip(t, b)))
            print("helper", hex(a), len(b), len(t), miss, cert.sha(b), cert.sha(t))
    return rows, bytes(blob)


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == cert.SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", cert.SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {v["start"]: v for v in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    check(all(text["sh_addr"] <= a < idx[a]["end"] <= text["sh_addr"]+text["sh_size"]
              for a in SIZES), ".text")

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    dyn = {a:v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8}
    rela = elf.get_section_by_name(".rela.dyn")
    copy, = [r for r in rela.iter_relocations() if r["r_offset"] == row.COPY]
    check(copy["r_info_type"] == 6 and
          elf.get_section(rela["sh_link"]).get_symbol(copy["r_info_sym"]).name == "memcpy", "memcpy")
    stub = read(RESUME, 6)
    plt = elf.get_section_by_name(".rela.plt")
    imp, = [r for r in plt.iter_relocations() if r["r_offset"] == cert.destination(stub, RESUME, 2)]
    check(stub[:2] == b"\xff\x25" and imp["r_info_type"] == 7 and
          elf.get_section(plt["sh_link"]).get_symbol(imp["r_info_sym"]).name == "_Unwind_Resume", "resume")
    rows, blob = replay(folder/"first", read, idx, dyn)
    check((rows, blob) == replay(folder/"second", read, idx, dyn), "repeat")
    controls = row.functions(folder/"control")
    for r in rows[:-1]:
        name = r["symbol"]
        b = controls[name][1].data()
        print("borrowed", name, len(b), cert.sha(b))
        check(cert.sha(b) == r["source_body_sha256"] if name == "latency" else len(b) == 516, name)
    census = json.dumps(dict(target_sha256=cert.SHA, records=rows), indent=2, sort_keys=True)+"\n"
    for name, raw in [("bodies.bin", blob), ("census.json", census.encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("PASS", len(rows), "windows", len(blob), "placed bytes and low-bit controls")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (a, r) in enumerate(zip(SIZES, records, strict=True)):
        check((r["start"], r["end"]) == (a, a+SIZES[a]), "extent")
        label = {PUT: "Two timestamps and peer JSON line", 0x4e3dfb0: "Clocked latency map writer",
                 0x4e3e440: "Clocked timestamp and peer writer", 0x4e3e650: "Clocked RPC request writer",
                 0x4e3eed0: "Clocked incoming TCP stream writer", 0x4e3f320: "Clocked RPC store size writer",
                 0x4e40220: "Clocked peer timeout writer"}[a]
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="foundation", target="node115",
                            label=f"{label} ({a:#x})", start=a, end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=SIZES[a], body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 ThinLTO rolling writer",
                            boundary_basis="Complete #115 .text FDE, producer call and full Rust STT_FUNC",
                            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cert = load("listener-certificates", "compare.py")
    row = load("event-json-row", "census.py")
    event = load("event-writer", "census.py")
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
