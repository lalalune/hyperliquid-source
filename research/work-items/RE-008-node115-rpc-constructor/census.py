"""Static whole-function comparison of the #115 RPC store constructor."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re008-rpc-constructor-4faf560"
START, END = 0x4faf560, 0x4faf9c0
PIN, WORKER, STORES = 0x15dacd0, 0x4f35760, 0x4f33710
TX, BLOCK, OWNER = 0x64e7258, 0x64e7260, 0x64e7208
PANIC, RESUME, COPY, ALLOC, OOM = 0x64df4c0, 0x63f0a50, 0x64df508, 0x64df480, 0x64df490
VT, INIT = 0x649fa68, 0x64f03d8
# Target destinations in order of occurrence, independent of compiler offsets.
EDGES = [
    0x649fa38, 0x5ab20d0, COPY, ALLOC, COPY, 0x649fa50, 0x5ab1ce0, COPY, ALLOC, COPY,
    0x91998a, 0x5ab72c0, ALLOC, COPY, INIT, 0x919994, VT, 0x15d6730, OOM, OOM, OOM,
    INIT, 0x6401200, 0x6401480, 0x64df9f0, VT, PIN, PANIC, WORKER, 0x4f35570, STORES,
    PANIC, 0x4f31640, TX, PANIC, 0x4f30d40, OWNER, RESUME, PANIC, PANIC,
]
HELPERS = {
    PIN: [0x64df4a0, 0x15e7680, RESUME],
    WORKER: [0x4f354e0, TX, BLOCK, 0x4f354e0, TX, BLOCK, OWNER, BLOCK, PANIC,
             BLOCK, PANIC, STORES, OWNER, STORES, OWNER, RESUME, PANIC],
    STORES: [TX, BLOCK, BLOCK, RESUME, PANIC],
    0x15e7680: [0x64df4a0],
}
SLOTS = {
    TX: 0x5a8e800, BLOCK: 0x5a8e320, OWNER: 0x5a8c110, PANIC: 0x1680cab,
    ALLOC: 0x6355830, OOM: 0x141e251, 0x64df9f0: 0x5c87d50, 0x64df4a0: 0x635de30,
    0x6401218: 0x15d8690, 0x6401220: 0x15d2fb0, VT: WORKER, VT+24: END, 0x64e7488: START,
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return sha256(b).hexdigest()


def u32(b, pos):
    return struct.unpack_from("<I", b, pos)[0]


def dest(b, va, off):
    return va + off + 4 + struct.unpack_from("<i", b, off)[0]


def relocs(obj, sec):
    table = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        yield r, s.name or obj.get_section(s["st_shndx"]).name


def extract(folder):
    obj, = [ELFFile(io.BytesIO(f.read_bytes())) for f in folder.glob("*.o")
            if b".text.construct\0" in f.read_bytes()]
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name("construct")
    sec = obj.get_section(sym["st_shndx"])
    check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
          sym["st_size"] == sec["sh_size"] and sec.name == ".text.construct", "symbol extent")
    return obj, sec


def decode(b):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = list(cs.disasm(b, 0))
    check(len(ins) == 202 and sum(i.size for i in ins) == len(b), "incomplete decode")
    return ins


def boundaries(ins):
    return {i.address: k for k, i in enumerate(ins)} | {ins[-1].address + ins[-1].size: len(ins)}


def sites(lsda, ins):
    # zPLR, omitted LPStart, pcrel type table, ULEB call-site entries.
    check(lsda[:5] == bytes.fromhex("ff9b75016e"), "LSDA encoding")
    pos, stop = 5, 5 + lsda[4]
    index = boundaries(ins)
    rows = []
    while pos < stop:
        fields = []
        for _ in range(4):
            v, pos = fde_extents.uleb(lsda, pos, stop)
            fields.append(v)
        start, length, pad, action = fields
        rows.append([index[start], index[start+length], index[pad] if pad else None, action])
    return rows


def compare_ops(src, tgt):
    # Compare instructions, never modify or align the archived bytes. The order
    # changes only inside three groups with disjoint destination ranges.
    order = list(range(202))
    order[44:47] = [45, 46, 44]
    order[79:83] = [81, 82, 79, 80]
    order[91:97] = [94, 95, 96, 91, 92, 93]
    index = boundaries(tgt)
    branches, changed = [], []
    for k, j in enumerate(order):
        a, b = src[k], tgt[j]
        if a.mnemonic.startswith("j"):
            check(a.mnemonic == b.mnemonic and
                  order[boundaries(src)[a.operands[0].imm]] == index[b.operands[0].imm], k)
            branches.append([k, index[b.operands[0].imm]])
        elif a.mnemonic == "call" or "rip" in a.op_str:
            check(a.bytes[:-4] == b.bytes[:-4], k)
        elif k in (122, 123):
            # Check the sources of both return copies including the earlier spill.
            expected = {
                122: ("movaps xmm0, xmmword ptr [rsp + 0x10]", "mov qword ptr [rbx], r14"),
                123: ("movups xmmword ptr [rbx], xmm0", "mov qword ptr [rbx + 8], r12"),
            }
            check((a.mnemonic+" "+a.op_str, b.mnemonic+" "+b.op_str) == expected[k], k)
        else:
            op = a.op_str
            if 6 <= k < 125 or k in (156, 184):
                op = op.replace("r14", "TMP").replace("r15", "r14").replace("TMP", "r15")
            # Lifetime-specific offsets. tx spill is dead before rx takes its slot.
            slots = {8: (8, 16), 37: (40, 32), 66: (16, 64), 67: (24, 72),
                     80: (48, 32), 82: (64, 48), 87: (48, 32), 88: (64, 48),
                     144: (7, 15), 145: (7, 15), 146: (160, 24), 150: (160, 24),
                     175: (16, 64), 186: (40, 32), 193: (8, 16), 196: (8, 16)}
            if k in slots:
                old, new = slots[k]
                op = op.replace(f"[rsp + {old if old < 10 else hex(old)}]", f"[rsp + {hex(new)}]")
            check((a.mnemonic, op) == (b.mnemonic, b.op_str), (k, op, b.op_str))
        if k != j or a.bytes != b.bytes:
            changed.append([k, j, a.bytes.hex(), b.bytes.hex()])
    return branches, changed


def inspect(root, target, read, frames):
    obj, sec = extract(root/"base")
    body = sec.data()
    check(len(body) == 1127, "candidate size")
    src, tgt = decode(body), decode(target)
    branches, changed = compare_ops(src, tgt)
    links, names = [], {}
    operands = [(a, b) for a, b in zip(src, tgt) if a.mnemonic == "call" or "rip" in a.op_str]
    for (r, name), (a, b), end in zip(relocs(obj, sec), operands, EDGES, strict=True):
        off = a.address+a.size-4
        at = b.address+b.size-4
        kind = 2 if a.mnemonic != "call" else (9 if "rip" in a.op_str else 4)
        check((r["r_offset"], r["r_info_type"], r["r_addend"], u32(body, off)) ==
              (off, kind, -4, 0) and dest(target, START, at) == end, name)
        check(names.setdefault(end, name) == name, name)
        links.append(dict(source_offset=off, type=kind, symbol=name, target_field=hex(START+at),
                          destination=hex(end)))
    check(len(set(names.values())) == len(names), "merged symbols")
    for end, token in {0x5ab20d0: "rpc2tx", 0x5ab1ce0: "rpc5block", 0x5ab72c0: "rpc7channel",
                       0x15d6730: "rpc6launch", COPY: "memcpy", ALLOC: "_rjem_malloc",
                       OOM: "handle_alloc_error", PIN: "pin..Pin", RESUME: "_Unwind_Resume",
                       0x64df9f0: "Once4call", PANIC: "panic_in_cleanup", WORKER: "rpc..worker",
                       STORES: "rpc..Stores", 0x4f35570: "rpc..Sender", 0x4f31640: "up..Header",
                       0x4f30d40: "alloc..vec..Vec", INIT: "rpc4INIT"}.items():
        check(token in names[end], token)
    for va, size in [(0x91998a, 10), (0x919994, 19), (VT, 32), (0x6401200, 40), (INIT, 4)]:
        check(obj.get_section_by_name(names[va]).data() == read(va, size), hex(va))
    vt = obj.get_section_by_name(names[VT])
    (drop, dn), (poll, pn) = relocs(obj, vt)
    check([(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in (drop, poll)] ==
          [(0, 1, 0), (24, 1, 0)] and dn == names[WORKER] and "rpc6worker" in pn, "vtable")
    names[END] = pn
    once = obj.get_section_by_name(names[0x6401200])
    check([(r["r_offset"], r["r_info_type"], r["r_addend"]) for r, _ in relocs(obj, once)]
          == [(24, 1, 0), (32, 1, 0)], "Once vtable")

    helpers = {}
    for va, ends in HELPERS.items():
        s = obj.get_section_by_name(names[va])
        raw = s.data()
        native = read(va, frames[va]["end"]-va)
        linked = bytearray(raw)
        fields = []
        for (r, name), edge in zip(relocs(obj, s), ends, strict=True):
            off = r["r_offset"]
            check(r["r_addend"] == -4 and r["r_info_type"] == (9 if edge in SLOTS else 4)
                  and u32(raw, off) == 0 and dest(native, va, off) == edge, name)
            check(names.setdefault(edge, name) == name, name)
            struct.pack_into("<i", linked, off, edge-va-off-4)
            fields.append([off, name, hex(edge)])
        check(linked == native, "helper placement")
        helpers[hex(va)] = dict(raw=raw.hex(), fields=fields, target_sha256=sha(native),
                                raw_equal=sum(x == y for x, y in zip(raw, native)))
    gaps = {}
    for va, name in names.items():
        if name.startswith(".text.") and va not in HELPERS:
            raw = obj.get_section_by_name(name).data()
            gaps[hex(va)] = [len(raw), frames[va]["end"]-va, sha(raw)]
    eh = obj.get_section_by_name(".eh_frame")
    pc, = [r["r_offset"] for r, n in relocs(obj, eh) if n in ("construct", ".text.construct")]
    fb = eh.data()
    sf = fb[pc-8:pc-4+u32(fb, pc-8)]
    fr = frames[START]
    tf = read(fr["fde"], u32(read(fr["fde"], 4), 0)+4)
    check(u32(sf, 12) == len(body) and u32(tf, 12) == len(target), "frame extents")
    check(len(sf) == len(tf) and [i for i in range(21, len(sf)) if sf[i] != tf[i]] == [51]
          and sf[50:53] == bytes.fromhex("031303") and tf[50:53] == bytes.fromhex("031203"),
          "CFA advance_loc2")
    sl = obj.get_section_by_name(".gcc_except_table.construct").data()
    tl = read(fr["lsda"], len(sl))
    rows = sites(sl, src)
    check(rows == sites(tl, tgt) and sl[115:] == tl[115:], "exception ranges")
    controls = {}
    for variant in ("same_mode", "wrong_limit"):
        alt = extract(root/variant)[1].data()
        delta = [[i, a, b] for i, (a, b) in enumerate(zip(body, alt, strict=True)) if a != b]
        check(len(delta) == 1, delta)
        try:
            compare_ops(decode(alt), tgt)
        except ValueError:
            controls[variant] = delta
        else:
            raise ValueError(variant)
    return body, dict(frame=fr, source_length=len(body), source_body_sha256=sha(body),
                      target_body_sha256=sha(target), edges=links, branches=branches,
                      changed_instructions=changed, helpers=helpers, other_extents=gaps,
                      source_frame=sf.hex(), target_frame=tf.hex(), source_lsda=sl.hex(),
                      target_lsda=tl.hex(), call_sites=rows, controls=controls)


def run(a, b, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(va, n):
        off, = elf.address_offsets(va, n)
        return data[off:off+n]

    frames = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    check(text["sh_addr"] <= START < frames[START]["end"] == END <=
          text["sh_addr"] + text["sh_size"] and END in frames, "text extent")
    dyn = {p: (t, v) for p, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    for va, end in SLOTS.items():
        check(dyn[va] == (8, end) and end in frames, hex(va))
        print("RELATIVE", hex(va), hex(end))
    info, addend = dyn[COPY]
    check(info & 0xffffffff == 6 and addend == 0 and
          elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "memcpy", "memcpy import")
    for va in [0x2af1989, 0x2cbd05e]:
        raw = read(va, 6)
        check(raw[:2] == b"\xff\x15" and dest(raw, va, 2) == 0x64e7488, "incoming call")
        print("caller", hex(va), raw.hex())
    for va, path, line, col in [(0x649fa38, b"node/src/consensus/rpc.rs", 101, 37),
                                (0x649fa50, b"node/src/consensus/rpc.rs", 102, 50),
                                (0x6401480, b"base/src/lu.rs", 215, 36)]:
        check(dyn[va][0] == 8 and read(dyn[va][1], len(path)) == path and
              read(va+8, 16) == struct.pack("<QII", len(path), line, col), "Location")
        print("Location", hex(va), path.decode(), line, col)
    target = read(START, END-START)
    body, record = inspect(a, target, read, frames)
    check((body, record) == inspect(b, target, read, frames), "second build")
    for bad in (target[:-1], target+b"\x90", target[1:]+b"\x90"):
        try:
            compare_ops(decode(body), decode(bad))
        except ValueError:
            continue
        raise ValueError("extent control")
    for item in record["edges"]:
        off = int(item["target_field"], 16)-START
        for n in range(4):
            damaged = bytearray(target)
            damaged[off+n] ^= 1
            check(dest(damaged, START, off) != int(item["destination"], 16), "endpoint control")
    print("Rejected shifted, truncated and extended bodies and 160 field mutations")
    print(hex(START), hex(END), "unmatched", len(body), len(target), sha(body), sha(target))
    print("direct branches", record["branches"])
    print("LSDA instruction ranges", record["call_sites"])
    print("control differences", record["controls"])
    for item in record["edges"]:
        print(item["source_offset"], item["symbol"], item["target_field"], item["destination"])
    for va, row in record["helpers"].items():
        print("prior helper", va, "raw", row["raw_equal"], "placed", len(row["raw"])//2,
              "fields", len(row["fields"]))
    for va, row in record["other_extents"].items():
        print("unmatched child", va, *row)
    doc = dict(target="node115", sha256=SHA, records=[record])
    for name, raw in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    check(rec["frame"]["start"] == START and rec["frame"]["end"] == END and
          rec["source_length"] == 1127 and rec["source_body_sha256"] == bodies_sha, "extent")
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    w = dict(id=WINDOW_PREFIX, component="consensus", target="node115",
             label="Consensus RPC store and worker constructor (0x4faf560)",
             start=START, end=END, comparison_mode="extent-mismatch",
             source_kind="Rust 1.95.0 Arc, Tokio channel and boxed worker probe",
             boundary_basis="Complete #115 .text FDE and complete STT_FUNC construct, unequal extents",
             target_body_sha256=rec["target_body_sha256"], evidence=report,
             source=dict(path=path, encoding="binary", offset=0, length=1127, body_sha256=bodies_sha))
    return dict(windows=[w], evidence_sha256={report: census_sha, path: bodies_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
