"""RE-008 #3926. Pending batch retention policy from the mempool on Linux x86-64 node #115."""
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
WINDOW_PREFIX = "node115-re008-mempool-prune-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2e210f0, 0x2e215e6
COLLECT = (0x235c990, "spec_from_iter..SpecFromIter", 4)
DROP = (0x246df60, "btree..map..BTreeMap", 4)
FREE_SET = (0x246fa80, "btree..map..BTreeMap", 4)
FIELDS = {
    0x12f: (0x22bc9a0, "btree..set..BTreeSet", 4),
    0x1b0: (0x24c1880, "10retain_mut17h", 4),
    0x24d: COLLECT, 0x288: DROP,
    0x337: (0x239bb30, "btree..map..ExtractIf", 4),
    0x3a3: (0x2dfd4b0, "drop_in_place$LT$probe..Group", 4),
    0x444: COLLECT, 0x478: DROP,
    0x49c: FREE_SET, 0x4e4: FREE_SET,
    0x4ec: (0x63f0a50, "_Unwind_Resume", 4),
    0x4f2: (0x64df4c0, "panic_in_cleanup", 9),
}


def packet(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent/path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def extract(folder, control=False):
    all_defs = {}
    for path in sorted(folder.glob("*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                all_defs[sym.name] = (obj, sym)
    obj, sym = all_defs["prune"]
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
    bindings = {}
    for r in rows:
        check(bindings.setdefault(r["symbol"], r["endpoint"]) == r["endpoint"], "call target")
    check(len(bindings) == len(set(FIELDS.values())), "call sharing")
    helpers = {}
    for row in rows:
        dest = int(row["endpoint"], 16)
        if dest in (0x63f0a50, 0x64df4c0):
            continue
        ob, sy = all_defs[row["symbol"].removeprefix(".text.")]
        sub = ob.get_section(sy["st_shndx"])
        check(sy["st_value"] == 0 and sy["st_size"] == len(sub.data()), "helper extent")
        refs = [(r["r_offset"], r["r_info_type"], r["r_addend"], label)
                for r, label in cert.relocations(ob, sub)]
        helpers[dest] = (sub.data(), refs)
    return sym.name, body, rows, cert.frame_records(obj, sym.name), helpers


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
    for code, pc in [(caller, 0x2e18ce0), (caller, 0x2e18e69), (cleanup, 0x2e1fdca)]:
        check(code[pc][0] == 0xe8 and cert.destination(code[pc], pc, 1) == START, hex(pc))
        print("xref", hex(pc), code[pc].hex(), hex(START))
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
    check([(i, v) for p, i, v in links if p == 0x64df4c0] == [(8, 0x1680cab)], "panic GOT")
    plt = read(0x63f0a50, 6)
    check(plt[:2] == b"\xff\x25" and cert.destination(plt, 0x63f0a50, 2) == 0x64ee178, "PLT")
    slot, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_offset"] == 0x64ee178]
    check(slot["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
        slot["r_info_sym"]).name == "_Unwind_Resume", "unwind GOT")
    print("PLT", plt.hex(), "0x64ee178 _Unwind_Resume, panic 0x64df4c0 -> 0x1680cab")
    ins = decode(START, END)
    check(idx[START]["fde"] == 0x11b2548 and idx[START]["lsda"], "target")
    for pc, raw in ins.items():
        op, = md.disasm(raw, pc)
        print(hex(pc), raw.hex(), (op.mnemonic+" "+op.op_str).rstrip())
    for pc in [0x2e212ae, 0x2e214a9]:
        check(ins[pc] == bytes.fromhex("4883f820"), "strict threshold")
    target = read(START, END-START)
    result = extract(folder/"first")
    check(result == extract(folder/"second"), "repeat")
    name, body, rows, frame, helpers = result
    for addr, (src, refs) in helpers.items():
        n = idx[addr]["end"] - addr
        fixed = set(range(len(src)))
        for off, kind, addend, label in refs:
            check(kind in (2, 4, 9) and addend == -4, (addr, label))
            fixed.difference_update(range(off, off+4))
        linked = read(addr, n)
        equal = sum(src[j] == linked[j] for j in fixed) if n == len(src) else None
        print("helper", hex(addr), "source", len(src), cert.sha(src), "target", n,
              cert.sha(linked), "fixed", equal, "/", len(fixed))
    inner, refs = helpers[0x239bb30]
    check(cert.sha(inner) == "b49dd6271315a88389c2a161dc18ed41846dd2a8b746a28055f003ac321c5fb2" and
          inner == (HERE.parent/"RE-008-node115-mempool-tree-prune/bodies.bin").read_bytes(),
          "same tree predicate")
    check([(o,k,a) for o,k,a,_ in refs] == [(0xe3,9,-4),(0x286,4,-4)] and
          refs[0][3] == "memcmp" and "remove_kv_tracking" in refs[1][3], "tree calls")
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
    for mode in ["inclusive", "always_collect", "invert"]:
        alt = extract(folder/mode, True)
        delta = [i for i, (a,b) in enumerate(zip(body, alt)) if a != b] if len(alt)==len(body) else None
        print("control", mode, len(alt), cert.sha(alt), delta)
        if mode == "invert":
            tree = packet("tree", "RE-008-node115-mempool-tree-prune/census.py")
            tree.cert, tree.check = cert, check
            opposite = tree.extract(folder/mode, True)
            print("opposite iterator", len(opposite), cert.sha(opposite))
            check(alt == body and len(opposite) == 778 and opposite != inner, "predicate")
        else:
            if mode == "inclusive":
                check(delta == [449, 956] and all(alt[i] == 33 for i in delta), mode)
            else:
                check(len(alt) == 1313, mode)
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
                  label="Mempool retain batches referenced by pending blocks",
                  start=START, end=END, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=path, encoding="binary", offset=0, length=END-START,
                              body_sha256=r["source_body_sha256"]),
                  source_kind="Rust 1.95.0 L1Map retain over flattened block keys",
                  boundary_basis="Complete #115 .text FDE, mempool calls at 0x2e18ce0 and 0x2e18e69, STT_FUNC",
                  evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    cert = packet("cert", "RE-008-node115-listener-certificates/compare.py")
    check = cert.check
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
