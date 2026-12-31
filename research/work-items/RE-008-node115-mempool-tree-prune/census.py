"""RE-008 #3926. Tree-backed batch pruning from the mempool on Linux x86-64 node #115."""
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
WINDOW_PREFIX = "node115-re008-mempool-tree-prune-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x239bb30, 0x239be47

FIELDS = {
    0xe3: (0x64dfb50, "memcmp", 9),
    0x286: (0x1d5d160, "18remove_kv_tracking17h", 4),
}


def packet(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract(folder, control=False):
    candidates = []
    callers = []
    for path in sorted(folder.glob("*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            if "btree..map..ExtractIf" in sym.name and "4next17h" in sym.name:
                candidates.append((obj, sym))
            if sym.name == "prune":
                caller = obj.get_section(sym["st_shndx"])
                callers.append((caller.data(), list(cert.relocations(obj, caller))))
    (obj, sym), = candidates
    (outer, calls), = callers
    call, = [r for r, label in calls if label == sym.name]
    check(call["r_info_type"] == 4 and call["r_addend"] == -4 and
          outer[call["r_offset"]-1] == 0xe8, "compiler caller")
    sec = obj.get_section(sym["st_shndx"])
    body = sec.data()
    check(sec.name == ".text."+sym.name and sym["st_value"] == 0
          and sym["st_size"] == len(body), "symbol extent")
    if control:
        return body
    rows = []
    for r, label in cert.relocations(obj, sec):
        p = r["r_offset"]
        dest, role, kind = FIELDS[p]
        check(r["r_addend"] == -4 and r["r_info_type"] == kind and
              body[p:p+4] == bytes(4) and role in label, label)
        rows.append(dict(offset=p, width=4, type=kind, symbol=label, addend=-4, endpoint=hex(dest)))
    check([r["offset"] for r in rows] == list(FIELDS), "relocation set")
    return sym.name, body, rows, cert.frames(obj, sym.name, cert.MAP), outer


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

    caller = decode(0x2e157c0, 0x2e197f5)
    cleanup = decode(0x2e1f9b0, 0x2e1fe27)
    prune = decode(0x2e210f0, 0x2e215e6)
    for code, pc, dest in [
        (caller, 0x2e18ce0, 0x2e210f0), (caller, 0x2e18e69, 0x2e210f0),
        (cleanup, 0x2e1fdca, 0x2e210f0), (prune, 0x2e2121e, 0x22bc9a0),
        (prune, 0x2e2129f, 0x24c1880), (prune, 0x2e21426, START),
        (prune, 0x2e21492, 0x2dfd4b0), (prune, 0x2e21533, 0x235c990),
    ]:
        check(code[pc][0] == 0xe8 and cert.destination(code[pc], pc, 1) == dest, hex(pc))
        print("xref", hex(pc), code[pc].hex(), hex(dest))
    for pc, raw in prune.items():
        if 0x2e21101 <= pc <= 0x2e21123 or 0x2e21420 <= pc <= 0x2e214ba:
            op, = md.disasm(raw, pc)
            print(hex(pc), raw.hex(), (op.mnemonic+" "+op.op_str).rstrip())
    pc = 0x2e179b0
    code = caller[pc]
    check(code[:3] == bytes.fromhex("488d15") and cert.destination(code, pc, 3) == 0x6451bb8, "Location")
    path = b"node/src/consensus/mempool.rs"
    check(read(0x44f69a, len(path)) == path and
          read(0x6451bc0, 16) == struct.pack("<QII", len(path), 516, 38), "mempool")
    print(hex(pc), code.hex(), path, "516:38")
    links = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    check([(info, value) for p, info, value in links if p == 0x6451bb8] ==
          [(8, 0x44f69a)], "Location pointer")
    check(not any(START <= p < END for p, _, _ in links), "dynamic relocation")
    (info, addend), = [(i, v) for p, i, v in links if p == 0x64dfb50]
    cmp_sym = elf.get_section_by_name(".dynsym").get_symbol(info >> 32)
    check(info & 0xffffffff == 6 and addend == 0 and cmp_sym.name == "memcmp", "memcmp GOT")
    print("GLOB_DAT", hex(0x64dfb50), cmp_sym.name)
    decode(0x1d5d160, 0x1d5d51a)
    ins = decode(START, END)
    check(idx[START]["fde"] == 0xd06338 and not idx[START]["lsda"], "target")
    for pc, raw in ins.items():
        op, = md.disasm(raw, pc)
        print(hex(pc), raw.hex(), (op.mnemonic+" "+op.op_str).rstrip())
    check(ins[0x239bc09] == bytes.fromhex("ba20000000") and
          ins[0x239bd8b] == bytes.fromhex("48ff08"), "compare length and removal count")
    target = read(START, END-START)
    result = extract(folder/"first")
    check(result == extract(folder/"second"), "repeat")
    name, body, rows, frame, outer = result
    print("unmatched caller prune", len(outer), cert.sha(outer), "vs", 0x2e215e6-0x2e210f0)
    check(len(outer) != 0x2e215e6-0x2e210f0, "revisit caller")
    check(len(body) == len(target), "extent")
    placed = bytearray(body)
    for row in rows:
        p, dest = row["offset"], int(row["endpoint"], 16)
        pc, = [a for a, raw in ins.items() if a + len(raw) == START+p+4]
        opcode = b"\xff\x15" if row["type"] == 9 else b"\xe8"
        check(ins[pc].startswith(opcode) and cert.destination(target, START, p) == dest, hex(pc))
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
    for mode, size in [("wider", 794), ("invert", 778)]:
        alt = extract(folder/mode, True)
        check(alt != body and len(alt) == size, mode)
        print("control", mode, len(alt), cert.sha(alt))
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
    window = dict(id=WINDOW_PREFIX+format(START, "x"), component="consensus", dependency="rust-alloc", target="node115",
                  label="Mempool BTreeMap ExtractIf::next, 32-byte keys and 72-byte batches",
                  start=START, end=END, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=path, encoding="binary", offset=0, length=END-START,
                              body_sha256=r["source_body_sha256"]),
                  source_kind="Rust 1.95.0 alloc BTreeMap::retain with BTreeSet membership",
                  boundary_basis="Complete #115 .text FDE, mempool call at 0x2e21426, STT_FUNC",
                  evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    cert = packet("cert", "RE-008-node115-listener-certificates/compare.py")
    check = cert.check
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
