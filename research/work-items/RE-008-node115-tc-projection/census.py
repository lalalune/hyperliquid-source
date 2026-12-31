"""RE-008 #3926. Verify the TC projection, callers, serializer chain and map build."""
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
WINDOW_PREFIX = "node115-re008-tc-projection-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, BUILD, COLLECT = 0x4e2a3c0, 0x4e2a4dc, 0x4dbffc0, 0x5ba6950
SLOTS = {0x64eb2e8: VA, 0x64e8658: 0x4f44890, 0x64df4a0: 0x635de30}
SITES = {
    VA: {0xed: (COLLECT, "SpecFromIterNested"), 0xf8: (BUILD, "3map5build17h")},
    BUILD: {0x2f: (0x5b2d1d0, "dedup_by"), 0x69: (0x516c140, "BTreeMap"),
            0x9c: (0x58027b0, "shrink_to"), 0xcf: (0x53e5db0, "insertion_sort_shift_left"),
            0xe2: (0x64e8658, "driftsort_main"), 0x115: (0x64df4a0, "_rjem_sdallocx"),
            0x11d: (0x63f0a50, "_Unwind_Resume")},
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def context(read, idx, elf):
    pending = SLOTS.copy()
    for a, info, val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if a in pending:
            check(info == 8 and pending.pop(a) == val, "relative")
            print("RELATIVE", hex(a), hex(val))
    check(not pending, pending)
    resume = read(0x63f0a50, 6)
    plt = elf.get_section_by_name(".rela.plt")
    slot = cert.destination(resume, 0x63f0a50, 2)
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    check(resume[:2] == b"\xff\x25" and jump["r_info_type"] == 7 and
          elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume", "PLT")
    print("_Unwind_Resume", hex(slot))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = {}
    for a, end in [(0x57e7f20, 0x57e82e0), (0x57e82e0, 0x57e886c), (0x4eca000, 0x4eca5cf),
                   (0x4ec9510, 0x4ec996c), (0x5104f60, 0x51051a5), (0x4ec87d0, 0x4ec89df),
                   (VA, END), (BUILD, BUILD+289), (COLLECT, COLLECT+1271)]:
        check(idx[a]["end"] == end, hex(a))
        code = list(md.disasm(read(a, end-a), a))
        check(sum(i.size for i in code) == end-a, "decode")
        instructions.update({i.address: i for i in code})

    def anchor(pc, pattern):
        b = bytes.fromhex(pattern)
        check(pc in instructions and read(pc, len(b)) == b, hex(pc))
        print(hex(pc), pattern)

    for pc, d in [(0x57e826c, 0x64eb2e8), (0x57e833b, 0x64eb2e8), (0x4eca041, 0x57e7f20),
                  (0x4eca04c, 0x4ec8e80), (0x4eca145, 0x57e82e0), (0x4eca150, 0x4ec9510),
                  (0x4ec95a5, 0x5104f60), (0x5105024, 0x4ec87d0)]:
        op = b"\xff\x15" if d in SLOTS else b"\xe8"
        anchor(pc, (op+struct.pack("<i", d-pc-len(op)-4)).hex())
    anchor(0x57e82f7, "49bd0100000000000080488b064a8d0c2848c1f83f4821c8")
    anchor(0x57e8330, "4983c408488d7b084c89e6")
    anchor(0x57e8341, "4983c502e906020000")
    anchor(0x57e8550, "4c892b")
    anchor(0x4eca14a, "4889e74c89f6")
    anchor(0x4ec9524, "49bc0500000000000080488b064a8d0c204883c1fc48c1f83f4821c8")
    for pc, table, branch in [(0x57e830f, 0x935a28, 0x57e8330), (0x4ec9540, 0x9180f8, 0x4ec957c)]:
        anchor(pc, "488d0d"+struct.pack("<i", table-pc-7).hex()+"486304814801c8ffe0")
        check(table+struct.unpack("<i", read(table+16, 4))[0] == branch, "entry 4")
        print(hex(table), 4, hex(branch))
    anchor(0x4ec957c, "4983c6084c893424488d3591f4a4fb4c8d0531f4a4fbba0d00000041b9020000004889dfb904000000")
    anchor(0x510500a, "488bb42470010000")
    check(read(0x918a1c, 13) == b"OutMsgConcise" and read(0x9189c3, 2) == b"Tc", "variant")
    print("OutMsgConcise Tc")
    for pc, off, key, label, writer in [
        (0x4ec8876, 32, 0x9188f1, b"round", 0x5113050),
        (0x4ec8893, 40, 0x918983, b"high_qc_round", 0x5113050),
        (0x4ec88b0, 48, 0x459180, b"hardfork", 0x51117b0),
        (0x4ec88cd, 0, 0x918990, b"validator_to_attested_round", 0x51123f0),
    ]:
        prefix = bytes([0x49, 0x8d, 0x4e, off]) if off else b""
        prefix += b"\x48\x8d\x35"+struct.pack("<i", key-pc-len(prefix)-7)
        prefix += b"\x48\x89\xe7\xba"+struct.pack("<I", len(label))
        if not off:
            prefix += b"\x4c\x89\xf1"
        anchor(pc, (prefix+b"\xe8"+struct.pack("<i", writer-pc-len(prefix)-5)).hex())
        check(read(key, len(label)) == label and writer in idx, "field")
        print(off, label, hex(key), hex(writer))


def extract(folder):
    funcs = {}
    for p in folder.glob("node.node.*.o"):
        o = ELFFile(io.BytesIO(p.read_bytes()))
        for s in o.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                funcs[s.name] = o, s
    name, = [n for n in funcs if "3map7project17h" in n]
    names = {VA: name}
    result = {}
    for a in (VA, BUILD, COLLECT):
        name = names[a]
        o, s = funcs[name]
        sec = o.get_section(s["st_shndx"])
        check(sec.name == ".text."+name and s["st_value"] == 0 and
              sec["sh_size"] == s["st_size"], "function section")
        if folder.name == "stride":
            check(a == VA and len(sec.data()) == 296, "short stride control size")
            return sec.data()
        if a == COLLECT:
            result[a] = name, sec.data()
            continue
        rows = []
        for r, sym in cert.relocations(o, sec):
            off = r["r_offset"]
            dest, stem = SITES[a][off]
            kind = 9 if dest in SLOTS else 4
            check(stem in sym and r["r_info_type"] == kind and r["r_addend"] == -4 and
                  sec.data()[off:off+4] == bytes(4), sym)
            if a == VA:
                names[dest] = sym.removeprefix(".text.")
                if sym.startswith(".text."):
                    check(funcs[names[dest]][0] is o, "local section")
            rows.append(dict(offset=off, type=kind, width=4, addend=-4, symbol=sym, endpoint=hex(dest)))
        check([r["offset"] for r in rows] == list(SITES[a]), "sites")
        parts = cert.frames(o, name, cert.MAP) if a == VA else cert.frame_records(o, name)
        result[a] = name, sec.data(), rows, parts
    return result


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    context(read, idx, elf)
    builds = extract(folder/"first")
    check(builds == extract(folder/"second"), "two builds")
    name, body = builds[COLLECT]
    print("collector", name, len(body), cert.sha(body), "target", 1271, cert.sha(read(COLLECT, 1271)))
    records, bodies = [], bytearray()
    for a in (VA, BUILD):
        name, b, rows, parts = builds[a]
        end = idx[a]["end"]
        text = elf.get_section_by_name(".text")
        check(text["sh_addr"] <= a < end == a+len(b) <= text["sh_addr"]+text["sh_size"], "extent")
        t = read(a, len(b))
        placed = bytearray(b)
        for off, (dest, _) in SITES[a].items():
            check(cert.destination(t, a, off) == dest, hex(off))
            struct.pack_into("<i", placed, off, dest-a-off-4)
        stats = cert.byte_progress.compare(b, t, rows)
        print(hex(a), hex(end), name, cert.sha(b), cert.sha(t), stats)
        check(placed == t and stats["relocation_qualified"], stats)
        cert.verify_frame(a, parts, read, idx[a])

        def agrees(candidate):
            return len(candidate) == len(b) and cert.byte_progress.compare(
                b, candidate, rows)["relocation_qualified"] and all(
                    cert.destination(candidate, a, i) == d for i, (d, _) in SITES[a].items())

        check(agrees(t) and not agrees(t[:-1]) and not agrees(t+b"\xcc"), "bounds")
        for i in range(len(t)):
            bad = bytearray(t)
            bad[i] ^= 1
            check(not agrees(bad), i)
        records.append(dict(start=a, end=end, fde=idx[a], symbol=name, source_offset=len(bodies),
                            relocations=rows, comparison=stats, source_body_sha256=cert.sha(b),
                            target_body_sha256=cert.sha(t)))
        bodies.extend(b)
    _, candidate, rows, _ = extract(folder/"swapped")[VA]
    stats = cert.byte_progress.compare(candidate, read(VA, END-VA), rows)
    check(not stats["relocation_qualified"], "round swap")
    print("swapped", len(candidate), cert.sha(candidate), stats)
    short = extract(folder/"stride")
    check(len(short) != END-VA, "stride")
    print("96-byte stride", len(short), cert.sha(short))
    report = dict(target_sha256=SHA, records=records)
    for name, raw in [("bodies.bin", bodies), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("PASS TC projection and existing builder, 573 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    r = records[0]
    check((r["start"], r["end"]) == (VA, END), "builder")
    row = dict(id=WINDOW_PREFIX+"4e2a3c0", component="consensus", target="node115",
               label="Consensus OutMsgConcise Tc projection (0x4e2a3c0)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO TC projection",
               boundary_basis="Complete #115 .text FDE, two GOT callers and full project STT_FUNC",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", HERE.parent/"RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
