"""RE-008 #3926. Node #115 rejected batch cleanup during collection."""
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
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re008-mempool-rejected-drops-"
ROW, VEC, SLOT = 0x22fa420, 0x22fe9a0, 0x64df4a0
CASES = {
    ROW: (0x22fa47e, "rejected batch", [0x2c, 0x47]),
    VEC: (0x22fea58, "vector of rejected batches", [0x20, 0xaa]),
}


def extract(path, control=False):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    found = {}
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] != "STT_FUNC" or "drops..Reason" not in sym.name:
            continue
        a = VEC if "alloc..vec..Vec" in sym.name else ROW
        sec = obj.get_section(sym["st_shndx"])
        body = sec.data()
        check(a not in found and "drop_in_place" in sym.name and not sym["st_value"]
              and len(body) == sym["st_size"] and sec.name == ".text." + sym.name, "STT_FUNC")
        if control:
            found[a] = body
            continue
        rows = []
        for r, label in cert.relocations(obj, sec):
            i = r["r_offset"]
            check(r["r_info_type"] == 9 and r["r_addend"] == -4 and label == "_rjem_sdallocx"
                  and body[i:i+4] == bytes(4), "GOTPCREL")
            rows.append(dict(offset=i, width=4, type=9, symbol=label, addend=-4, endpoint=hex(SLOT)))
        check([r["offset"] for r in rows] == CASES[a][2], "operands")
        found[a] = (sym.name, body, rows, cert.frames(obj, sym.name, cert.MAP))
    check(found.keys() == CASES.keys(), "pair and vector")
    return found


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "node identity")
    print("RE-008 #3926 Linux x86-64 node #115", SHA, "capstone", capstone.__version__)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    def decode(a, end):
        check(text["sh_addr"] <= a < end == idx[a]["end"] <= text["sh_addr"]+text["sh_size"], hex(a))
        raw = read(a, end-a)
        ins = {i.address: i for i in md.disasm(raw, a)}
        check(sum(i.size for i in ins.values()) == len(raw), "decode")
        print("FDE", hex(idx[a]["fde"]), hex(a), hex(end), cert.sha(raw), len(ins))
        return ins

    outer = decode(0x2e1f9b0, 0x2e1fe27)
    caller = decode(0x23669d0, 0x2366e17)
    for pc, dest in [(0x2e1fac7, 0x23669d0), (0x2e1fdca, 0x2e210f0),
                     (0x2366a69, 0x2dd4310), (0x2366c8d, 0x2dd4310),
                     (0x2366dda, ROW), (0x2366de2, VEC), (0x2366df7, ROW), (0x2366e0a, VEC)]:
        i = (outer if pc >= 0x2e1f9b0 else caller)[pc]
        check(i.bytes[0] == 0xe8 and cert.destination(i.bytes, pc, 1) == dest, "call")
        print("xref", hex(pc), i.bytes.hex(), hex(dest))
    for table, lo, hi in [(caller, 0x2366dd2, 0x2366e17), (outer, 0x2e1fcb3, 0x2e1fd19)]:
        for pc, i in table.items():
            if lo <= pc < hi:
                print(hex(pc), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    links = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    check([(i, v) for p, i, v in links if p == SLOT] == [(8, 0x635de30)], "allocator GOT")
    print("RELATIVE", hex(SLOT), "-> 0x635de30")
    first = extract(folder/"first.o")
    check(first == extract(folder/"second.o"), "two builds")
    alternatives = {m: extract(folder/(m+".o"), True) for m in ("single", "shift")}
    records, archive = [], bytearray()
    for a, (end, _, fields) in CASES.items():
        ins = decode(a, end)
        check(not idx[a]["lsda"] and not any(a <= p < end for p, _, _ in links), "LSDA/dynamic")
        for pc, i in ins.items():
            print(hex(pc), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
        name, body, rows, frame = first[a]
        target = read(a, end-a)
        check(len(target) == len(body), "extent")
        placed = bytearray(body)
        for p in fields:
            i, = [op for op in ins.values() if op.address+op.size == a+p+4]
            check("rip" in i.op_str and cert.destination(target, a, p) == SLOT, "target slot")
            struct.pack_into("<i", placed, p, SLOT-a-p-4)
            print("GOTPCREL", hex(i.address), hex(p), hex(SLOT))
        stats = cert.byte_progress.compare(body, target, rows)
        check(stats["relocation_qualified"] and placed == target, "placement")
        cert.verify_frame(a, frame, read, idx[a])
        print("source", name, cert.sha(body), "raw", stats["raw_equal_bytes"],
              "fixed", stats["equal_non_relocation_bytes"], "placed", len(placed))
        check(placed != target[:-1] and placed != target + bytes(1), "bounds")
        for n in range(len(body)):
            bad = bytearray(target)
            bad[n] ^= 1
            check(placed != bad, n)
        for mode, alt in alternatives.items():
            check(alt[a] != body, mode)
            delta = [j for j in range(len(body)) if alt[a][j] != body[j]] if len(alt[a]) == len(body) else None
            print("control", mode, len(alt[a]), cert.sha(alt[a]), delta)
        records.append(dict(start=a, end=end, fde=idx[a], symbol=name, source_offset=len(archive),
                            source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                            comparison=stats, relocations=rows))
        archive.extend(body)
    report = dict(target_sha256=SHA, records=records)
    for name, blob in [("bodies.bin", archive), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(blob)
        check((HERE/name).read_bytes() == blob, name)
    print("PASS", len(archive), "mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    if [(r["start"], r["end"]) for r in records] != [(a, c[0]) for a, c in CASES.items()]:
        raise ValueError("extents")
    windows = []
    for i, r in enumerate(records):
        a, end = r["start"], r["end"]
        windows.append(dict(
            id=WINDOW_PREFIX+format(a, "x"), component="consensus", dependency="rust-core", target="node115",
            label="Mempool drop glue for " + CASES[a][1], start=a, end=end,
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=r["source_offset"], length=end-a,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop_in_place, 104-byte (digest, reason)",
            boundary_basis="Full #115 FDE and STT_FUNC, unwind calls from 0x23669d0",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    src = HERE.parent/"RE-008-node115-listener-certificates/compare.py"
    spec = importlib.util.spec_from_file_location("cert", src)
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    check = cert.check
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
