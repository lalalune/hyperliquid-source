"""RE-008 #3926. Mempool admission on Linux x86-64 node #115."""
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
WINDOW_PREFIX = "node115-re008-mempool-admission-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2e215f0, 0x2e2183d

# Object field offsets, linked endpoints (slot for GOTPCREL), expected symbol roles.
FIELDS = {
    0x65: (0x64e87f0, "decode"),
    0xcd: (0x64e4f20, "cost"),
    0x192: (0x2df6730, "7dispose"),
    0x1c4: (0x64e4cb8, "9drop_slow"),
    0x225: (0x2dff490, "drop_in_place$LT$admit..Batch"),
    0x23b: (0x64e4cb8, "9drop_slow"),
    0x243: (0x63f0a50, "_Unwind_Resume"),
    0x249: (0x64df4c0, "panic_in_cleanup"),
}
SLOTS = {0x64e87f0: 0x36abb10, 0x64e4f20: 0x36c5a80,
         0x64e4cb8: 0x5a8e7c0, 0x64df4c0: 0x1680cab}


def packet(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract(folder, control=False):
    obj = ELFFile(io.BytesIO((folder/"admit.o").read_bytes()))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "9admission17h" in s.name]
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
        kind = 9 if dest in SLOTS else 4
        check(r["r_addend"] == -4 and r["r_info_type"] == kind and
              body[p:p+4] == bytes(4) and role in label, label)
        rows.append(dict(offset=p, width=4, type=kind, symbol=label, addend=-4, endpoint=hex(dest)))
    check([r["offset"] for r in rows] == list(FIELDS), "relocation set")
    check(rows[3]["symbol"] == rows[5]["symbol"], "Arc release")
    return sym.name, body, rows, cert.frame_records(obj, sym.name)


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

    for a, end, pc in [(0x2e098e0, 0x2e11140, 0x2e0d7c1), (0x2e1a120, 0x2e1b59f, 0x2e1aaac)]:
        caller = decode(a, end)
        code = caller[pc]
        check(code[0] == 0xe8 and cert.destination(code, pc, 1) == START, hex(pc))
        print("call", hex(pc), code.hex(), hex(START))
        # Track the final qword of the 72-byte payload on the success edges.
        if a == 0x2e098e0:
            sites = [0x2e0d7c6, 0x2e0d7ca, 0x2e0d7fe, 0x2e0d802, 0x2e0d80a,
                     0x2e0d80d, 0x2e0d881, 0x2e0d889, 0x2e0d8ef, 0x2e0d8f4,
                     0x2e0d8fc, 0x2e0d967, 0x2e0d970, 0x2e0d974, 0x2e0d978,
                     0x2e0da78, 0x2e0da7f, 0x2e0da83, 0x2e0dabe, 0x2e0dac6]
            check(cert.destination(caller[0x2e0d8ef], 0x2e0d8ef, 1) == 0x2db2090, "entry")
        else:
            sites = [0x2e1aab6, 0x2e1aafd, 0x2e1ab05, 0x2e1ab0d, 0x2e1ab10,
                     0x2e1abb5, 0x2e1abbd, 0x2e1ad7e, 0x2e1ad86, 0x2e1ad8c,
                     0x2e1ad99, 0x2e1ad9f, 0x2e1ada7]
            check(cert.destination(caller[0x2e1ad86], 0x2e1ad86, 2) == 0x64e8688, "check")
        for site in sites:
            op, = md.disasm(caller[site], site)
            print(hex(site), caller[site].hex(), op.mnemonic, op.op_str)
    pc = 0x2e1b3ce
    code = caller[pc]
    check(code[:3] == bytes.fromhex("488d15") and cert.destination(code, pc, 3) == 0x6451c00, "Location")
    path = b"node/src/consensus/mempool.rs"
    check(read(0x44f69a, len(path)) == path and
          read(0x6451c08, 16) == struct.pack("<QII", len(path), 338, 32), "mempool")
    print(hex(pc), code.hex(), path, "338:32")
    links = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    for slot, dest in {**SLOTS, 0x6451c00: 0x44f69a, 0x64e8688: 0x57bbfd0}.items():
        check([(info, value) for p, info, value in links if p == slot] == [(8, dest)], hex(slot))
        print("RELATIVE", hex(slot), hex(dest))
    ins = decode(START, END)
    check(len(ins) == 124 and idx[START]["fde"] == 0x11b259c, "target")
    check(ins[0x2e21610] == bytes.fromhex("483d404b4c00") and ins[0x2e21616][0] == 0x76,
          "unsigned inclusive size threshold")
    check(ins[0x2e216d3] == bytes.fromhex("41ffd5"), "call r13")
    target = read(START, END-START)
    result = extract(folder/"first")
    check(result == extract(folder/"second"), "repeat")
    name, body, rows, frame = result
    check(len(body) == len(target), "extent")
    placed = bytearray(body)
    for row in rows:
        p, dest = row["offset"], int(row["endpoint"], 16)
        pc, = [a for a, raw in ins.items() if a + len(raw) == START+p+4]
        check(cert.destination(target, START, p) == dest, hex(pc))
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
    # Exact edited immediates or changed extents, independent of live output.
    controls = {"limit": (589, [34]), "tag": (589, [426]),
                "stride": (589, [191, 247, 254]), "simple": (582, None), "map": (564, None)}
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
    window = dict(id=WINDOW_PREFIX+format(START, "x"), component="consensus", target="node115",
                  label="Mempool size guard, decode failure and saturating action weight",
                  start=START, end=END, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=path, encoding="binary", offset=0, length=END-START,
                              body_sha256=r["source_body_sha256"]),
                  source_kind="Rust 1.95.0 consensus admission with external decoder and weight",
                  boundary_basis="Complete #115 .text FDE, two consensus admission callers, STT_FUNC",
                  evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    cert = packet("cert", "RE-008-node115-listener-certificates/compare.py")
    check = cert.check
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
