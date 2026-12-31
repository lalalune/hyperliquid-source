"""RE-008 #3926. Vacant entry insertion from the mempool on Linux x86-64 node #115."""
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
WINDOW_PREFIX = "node115-re008-mempool-vacant-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2424d90, 0x2424e74

FIELDS = {
    0x50: (0x26d7800, "12insert_entry17h"),
    0xbd: (0x24be210, "10insert_mut17h"),
}


def packet(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract(folder, control=False):
    obj = ELFFile(io.BytesIO((folder/"insert.o").read_bytes()))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s.name == "install"]
    sec = obj.get_section(sym["st_shndx"])
    body = sec.data()
    check(sec.name == ".text."+sym.name and sym["st_value"] == 0
          and sym["st_size"] == len(body), "symbol extent")
    if control:
        return body
    rows = []
    for r, label in cert.relocations(obj, sec):
        p = r["r_offset"]
        dest, role = FIELDS[p]
        kind = 4
        check(r["r_addend"] == -4 and r["r_info_type"] == kind and
              body[p:p+4] == bytes(4) and role in label, label)
        rows.append(dict(offset=p, width=4, type=kind, symbol=label, addend=-4, endpoint=hex(dest)))
    check([r["offset"] for r in rows] == list(FIELDS), "relocation set")
    sec = obj.get_section_by_name(".eh_frame")
    rel, = cert.relocations(obj, sec)
    r, label = rel
    check(label == ".text.install" and r["r_info_type"] == 2 and
          r["r_addend"] == 0, "frame relocation")
    data = sec.data()
    split = r["r_offset"] - 8
    check(split == 4 + struct.unpack_from("<I", data)[0] and
          len(data) == split + 4 + struct.unpack_from("<I", data, split)[0], "CFI records")
    return sym.name, body, rows, (data[:split], data[split:], b"")


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "digest")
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
        ins = {i.address: bytes(i.bytes) for i in md.disasm(raw, a)}
        check(sum(map(len, ins.values())) == len(raw), "decode")
        print("FDE", hex(a), hex(end), cert.sha(raw), len(ins))
        return ins

    caller = decode(0x2e1a120, 0x2e1b59f)
    for pc, dest in [(0x2e1b278, 0x24252e0), (0x2e1b37e, START), (0x2e1b388, 0x2425560)]:
        check(caller[pc][0] == 0xe8 and cert.destination(caller[pc], pc, 1) == dest, hex(pc))
    for pc, raw in caller.items():
        if pc == 0x2e1b278 or 0x2e1b309 <= pc <= 0x2e1b388:
            op, = md.disasm(raw, pc)
            print(hex(pc), raw.hex(), (op.mnemonic+" "+op.op_str).rstrip())
    pc = 0x2e1b3ce
    code = caller[pc]
    check(code[:3] == bytes.fromhex("488d15") and cert.destination(code, pc, 3) == 0x6451c00, "Location")
    path = b"node/src/consensus/mempool.rs"
    check(read(0x44f69a, len(path)) == path and
          read(0x6451c08, 16) == struct.pack("<QII", len(path), 338, 32), "mempool")
    print(hex(pc), code.hex(), path, "338:32")
    links = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    check([(info, value) for p, info, value in links if p == 0x6451c00] ==
          [(8, 0x44f69a)], "Location pointer")
    check(not any(START <= p < END for p, _, _ in links), "dynamic relocation")
    for a, end in [(0x26d7800, 0x26d7a01), (0x24be210, 0x24be35c), (0x2425560, 0x24255c2)]:
        decode(a, end)
    ins = decode(START, END)
    check(idx[START]["fde"] == 0xd0c94c and not idx[START]["lsda"], "target")
    for pc, raw in ins.items():
        op, = md.disasm(raw, pc)
        print(hex(pc), raw.hex(), (op.mnemonic+" "+op.op_str).rstrip())
    check(ins[START+15] == bytes.fromhex("48833e00") and
          ins[START+19] == bytes.fromhex("7450"), "null to queue")
    target = read(START, END-START)
    result = extract(folder/"first")
    check(result == extract(folder/"second"), "repeat")
    name, body, rows, frame = result
    check(len(body) == len(target), "extent")
    placed = bytearray(body)
    for row in rows:
        p, dest = row["offset"], int(row["endpoint"], 16)
        pc, = [a for a, raw in ins.items() if a + len(raw) == START+p+4]
        check(ins[pc][0] == 0xe8 and cert.destination(target, START, p) == dest, hex(pc))
        struct.pack_into("<i", placed, p, dest-START-p-4)
        print("operand", hex(pc), ins[pc].hex(), hex(dest), row["symbol"])
    stats = cert.byte_progress.compare(body, target, rows)
    check(stats["relocation_qualified"] and placed == target, "placement")
    print("source", name, cert.sha(body), "raw", stats["raw_equal_bytes"], "fixed",
          stats["equal_non_relocation_bytes"], "placed", len(placed), cert.sha(placed))
    cert.verify_frame(START, frame, read, idx[START])
    check(placed != target[:-1] and placed != target+b"\x00", "bounds")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(placed != bad, i)
    controls = {"wider": (228, [170, 171, 174, 175]), "next": (231, None)}
    for mode, expected in controls.items():
        alt = extract(folder/mode, True)
        check(alt != body, mode)
        delta = [i for i in range(len(body)) if alt[i] != body[i]] if len(alt) == len(body) else None
        check((len(alt), delta) == expected, mode)
        print("control", mode, len(alt), cert.sha(alt), delta)
    record = dict(start=START, end=END, fde=idx[START], symbol=name, source_offset=0,
                  source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                  comparison=stats, relocations=rows)
    report = dict(target_sha256=SHA, records=[record])
    for file, blob in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/file).write_bytes(blob)
        check((HERE/file).read_bytes() == blob, file)
    print("PASS", len(body), "mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    r, = records
    if (r["start"], r["end"]) != (START, END):
        raise ValueError("extent")
    window = dict(id=WINDOW_PREFIX+format(START, "x"), component="foundation", target="node115",
                  label="L1Map vacant insertion for mempool, key 32 and value 88",
                  start=START, end=END, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=path, encoding="binary", offset=0, length=END-START,
                              body_sha256=r["source_body_sha256"]),
                  source_kind="Rust 1.95.0 L1Map layout model with sysroot BTreeMap and VecDeque",
                  boundary_basis="Complete #115 .text FDE, mempool call at 0x2e1b37e, STT_FUNC",
                  evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    cert = packet("cert", "RE-008-node115-listener-certificates/compare.py")
    check = cert.check
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
