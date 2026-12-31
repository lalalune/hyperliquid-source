"""RE-008 #3926. Bind concise message destruction to the serializer call sites."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "cert", HERE.parent/"RE-008-node115-listener-certificates/compare.py")
cert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cert)
check, sha, SHA = cert.check, cert.sha, cert.SHA
WINDOW_PREFIX = "node115-re008-concise-cleanup-"
BLOCK, RX, CHANGE, TX, VALUE, STEP = 0x4df82d0, 0x4df83b0, 0x4df84a0, 0x4df8940, 0x4d52430, 0x51dcbd0
SER, FREE, FAIL, RESUME = 0x4ec9310, cert.FREE, cert.FAIL, cert.RESUME
LOC = {0x64a36e8: (600, 48), 0x64a37a8: (198, 39)}
SUMMARY, BLOCK_SER, IO, SHORTEN, ABORT = 0x4ec7a00, 0x4ec8c00, 0x4e509c0, 0x4ec7b10, cert.ABORT
SIZES = {BLOCK: 219, RX: 235, CHANGE: 185, TX: 219, VALUE: 210, SUMMARY: 268, STEP: 938}
NAMES = {BLOCK: "Block", RX: "Received", CHANGE: "Change", TX: "Outgoing"}
STEMS = {a: "drop_in_place$LT$probe.."+label+"$GT$17h" for a, label in NAMES.items()}
STEMS.update({SUMMARY: "probe7summary17h", ABORT: "panic_in_cleanup",
              BLOCK_SER: "probe..Block$u20$as$u20$serde_core..ser..Serialize",
              IO: "drop_in_place$LT$std..io..error..Error", SHORTEN: "probe7shorten17h",
              STEP: "10dying_next17h", VALUE: "serde_json5value8to_value17h",
              SER: "Serialize$u20$for$u20$probe..Change$GT$9serialize",
              **{a: cert.STEMS[a] for a in (FREE, FAIL, RESUME)}, **dict.fromkeys(LOC, ".data.rel.ro.")})
SITES = {
    BLOCK: {0x22: FREE, 0x61: FREE, 0xc7: STEP},
    RX: {0x3d: BLOCK, 0xa0: FREE, 0xd7: STEP},
    CHANGE: dict.fromkeys((0x42, 0x59, 0x8f, 0xad), FREE),
    TX: {0x1d: BLOCK, 0x90: FREE, 0xc7: STEP},
    VALUE: {0xc: SER, 0x4d: FREE, 0x64: FREE, 0x9b: FREE, 0xb2: FREE, 0xc6: CHANGE, 0xce: RESUME},
    SUMMARY: {0x18: BLOCK_SER, 0x2a: BLOCK, 0x62: FREE, 0xa7: IO, 0xb7: FREE,
              0xc4: SHORTEN, 0xe7: FREE, 0xef: RESUME, 0xfa: BLOCK, 0x102: RESUME, 0x108: ABORT},
    STEP: {0xe5: FREE, 0x12a: FREE, 0x1f3: FREE, 0x388: FREE,
           0x38f: 0x64a36e8, 0x395: FAIL, 0x39e: 0x64a37a8, 0x3a4: FAIL},
}


def collect(folder):
    for file in sorted(folder.glob("probe.probe.*.o")):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            name = sym.name
            if not any(STEMS[a] in name for a in (*SIZES, SER, BLOCK_SER, IO, SHORTEN)):
                continue
            sec = obj.get_section(sym["st_shndx"])
            check(sec.name == ".text."+name and not sym["st_value"]
                  and sec["sh_size"] == sym["st_size"], "symbol "+name)
            yield name, obj, sec


def pick(funcs, a):
    matches = [f for f in funcs if STEMS[a] in f[0]]
    if a == VALUE:
        matches = [f for f in matches if f[1].get_section_by_name(".rela"+f[2].name) is not None]
        matches = [f for f in matches if any(STEMS[SER] in n for r, n in cert.relocations(f[1], f[2]))]
    item, = matches
    return item


def extract(folder):
    drop = list(collect(folder/"drop"))
    value = list(collect(folder/"value"))
    summary = list(collect(folder/"summary"))
    results = {}
    for a in SIZES:
        name, obj, sec = pick({VALUE: value, SUMMARY: summary}.get(a, drop), a)
        rows = {}
        for r, symbol in cert.relocations(obj, sec):
            i = r["r_offset"]
            dest = SITES[a][i]
            kind = 2 if dest in LOC else 9 if dest in (FREE, FAIL, ABORT) else 4
            check(i not in rows and r["r_addend"] == -4 and r["r_info_type"] == kind
                  and sec.data()[i:i+4] == bytes(4) and STEMS[dest] in symbol, (i, symbol))
            if a == SUMMARY and dest in (BLOCK_SER, BLOCK, IO, SHORTEN):
                helper, = [s for n, _, s in summary if n == symbol.removeprefix(".text.")]
                expected = {BLOCK_SER: 529, BLOCK: 219, IO: 173, SHORTEN: 364}
                check(helper["sh_size"] == expected[dest], "helper extent")
                if dest == BLOCK:
                    check(helper.data() == results[BLOCK][1], "summary drop differs")
            elif dest in (BLOCK, STEP):
                check(symbol.removeprefix(".text.") == pick(drop, dest)[0], "internal link")
            if dest in (CHANGE, SER):
                helper, = [s for n, _, s in value if n == symbol.removeprefix(".text.")]
                if dest == CHANGE:
                    check(helper.data() == results[CHANGE][1], "unwind drop differs")
                else:
                    check(helper["sh_size"] == 393, "serializer control")
            if dest in LOC:
                expected = next(k for k, v in cert.LOC.items() if v == LOC[dest])
                cert.location(obj, symbol, expected)
            rows[i] = dict(offset=i, type=kind, addend=-4, width=4, symbol=symbol, endpoint=hex(dest))
        check(list(rows) == list(SITES[a]), "all relocations")
        frame = cert.frame_records(obj, name) if a in (VALUE, STEP, SUMMARY) else cert.frames(obj, name, cert.MAP)
        results[a] = name, sec.data(), rows, frame
    return results


def matches(src, raw, a, sites):
    if len(src) != len(raw):
        return False
    placed = bytearray(src)
    for offset, dest in sites.items():
        struct.pack_into("<i", placed, offset, dest-a-offset-4)
    return placed == raw


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(a, n):
        i, = elf.address_offsets(a, n)
        return data[i:i+n]

    index = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    expected = {ABORT: 0x1680cab, FREE: 0x635de30, FAIL: 0x1680c10, **dict.fromkeys(LOC, 0x43a956)}
    got = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if a in expected and t == 8}
    check(got == expected and read(0x43a956, len(cert.PATH)) == cert.PATH, "RELATIVE")
    print("RELATIVE", {hex(a): hex(v) for a, v in sorted(got.items())}, cert.PATH.decode())
    for a, pair in LOC.items():
        check(read(a+8, 16) == struct.pack("<QII", len(cert.PATH), *pair), "Location")
        print(hex(a), pair, read(a, 24).hex())
    stub = read(RESUME, 6)
    plt = elf.get_section_by_name(".rela.plt")
    rel, = [r for r in plt.iter_relocations() if r["r_offset"] == cert.destination(stub, RESUME, 2)]
    check(stub[:2] == b"\xff\x25" and rel["r_info_type"] == 7
          and elf.get_section(plt["sh_link"]).get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume", "PLT")
    for parent, edges in (
        (0x4eca000, {0x4c: 0x4ec8e80, 0x63: RX, 0xdf: VALUE, 0x150: 0x4ec9510,
                     0x167: TX, 0x5a4: RX, 0x5bc: TX}),
        (0x57e8870, {0x28: SUMMARY}),
        (SER, {0xf8: 0x5112bb0}),
        (0x5112bb0, {0xc6: 0x4ec9dc0}),
        (0x4ec7a00, {0x17: 0x4ec8c00, 0x29: BLOCK, 0xf9: BLOCK}),
    ):
        end = index[parent]["end"]
        for off, dest in edges.items():
            pc = parent+off
            ins = read(pc, 5)
            check(pc+5 <= end and dest in index and ins[0] == 0xe8
                  and cert.destination(ins, pc, 1) == dest, "parent call")
            print(hex(parent), hex(end), hex(pc), ins.hex(), "->", hex(dest))
    for base, offset, literal in [(0x4ec8e80, 0xc4, b"sender"), (0x4ec8e80, 0xdd, b"msg"),
                                  (0x4ec9510, 0x44, b"OutMsgConcise"), (0x4ec8c00, 0x12e, b"qc"),
                                  (0x4ec8c00, 0x14e, b"tc"), (SER, 0xad, b"prev_round"),
                                  (SER, 0xe6, b"reason")]:
        pc = base+offset
        ins = read(pc, 7)
        addr = cert.destination(ins, pc, 3)
        check(pc+7 <= index[base]["end"] and ins[:3] == bytes.fromhex("488d35")
              and read(addr, len(literal)) == literal, "literal")
        print(hex(pc), ins.hex(), hex(addr), literal.decode())
    for arg, key, offset, literal in [(0x4d, 0x9f, 16, b"proposer"), (0xb8, 0xbc, 88, b"next_proposer"),
                                      (0xd5, 0xd9, 1, b"suspect"), (0xf2, 0xf6, 8, b"last_vote_round")]:
        base = 0x4ec9dc0
        field = read(base+arg, 4)
        ins = read(base+key, 15)
        addr = cert.destination(ins, base+key, 3)
        prefix = "4983c6" if offset == 8 else "498d4e"
        check(field == bytes.fromhex(prefix)+bytes([offset]) and ins[:3] == bytes.fromhex("488d35")
              and ins[10:] == b"\xba"+struct.pack("<I", len(literal))
              and read(addr, len(literal)) == literal, "round reason field")
        print(hex(base+arg), field.hex(), hex(base+key), ins.hex(), hex(addr), literal.decode())
    rebuilt = extract(folder/"first")
    check(rebuilt == extract(folder/"second"), "build drift")
    for mode, a, n in [("drop", BLOCK, 219), ("value", VALUE, 53)]:
        _, _, sec = pick(list(collect(folder/"control"/mode)), a)
        check(sec["sh_size"] == n and not matches(sec.data(), read(a, SIZES[a]), a, SITES[a]), "CGU control")
        print("two units", mode, hex(a), len(sec.data()), sha(sec.data()), "rejected")
    _, _, alt = pick(list(collect(folder/"control/summary")), SUMMARY)
    primary = rebuilt[SUMMARY][1]
    diff = [i for i, (x, y) in enumerate(zip(primary, alt.data())) if x != y]
    check(len(diff) == 6 and len(primary) == len(alt.data())
          and not matches(alt.data(), read(SUMMARY, 268), SUMMARY, SITES[SUMMARY]), "default control")
    print("unwrap_or_default", sha(alt.data()), diff, primary[57:67].hex(), alt.data()[57:67].hex())
    for a, size in [(BLOCK_SER, 529), (IO, 173), (SHORTEN, 364), (SER, 393)]:
        print("unmatched helper", hex(a), size, "vs", index[a]["end"]-a)
    records = []
    archive = bytearray()
    for a, size in SIZES.items():
        name, src, rows, frame = rebuilt[a]
        fde = index[a]
        check(text["sh_addr"] <= a < fde["end"] == a+size <= text["sh_addr"]+text["sh_size"]
              and len(src) == size, "extent")
        raw = read(a, size)
        fields = list(rows.values())
        stats = cert.byte_progress.compare(src, raw, fields)
        print(hex(a), hex(a+size), name, sha(src), sha(raw), stats)
        for i, row in rows.items():
            print(hex(i), row["type"], row["symbol"], row["endpoint"], raw[i:i+4].hex())
        check(stats["relocation_qualified"] and matches(src, raw, a, SITES[a]), "placement")
        cert.verify_frame(a, frame, read, fde)
        wrong = SITES[a].copy()
        wrong[next(iter(wrong))] += 1
        check(not matches(src, raw, a, wrong), "wrong placement")
        for bad in (raw[:-1], raw+b"\0"):
            check(not matches(src, bad, a, SITES[a]), "extent control")
        for i in range(size):
            bad = bytearray(raw)
            bad[i] ^= 1
            check(not matches(src, bad, a, SITES[a]), i)
        records.append(dict(start=a, end=a+size, fde=fde, symbol=name, source_offset=len(archive),
                            target_body_sha256=sha(raw), source_body_sha256=sha(src),
                            comparison=stats, relocations=fields))
        archive.extend(src)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, buf in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", archive)]:
        path = HERE/filename
        if write:
            path.write_bytes(buf)
        check(path.read_bytes() == buf, filename)
    print("PASS", len(archive), "mutations, seven placements, iterator already registered")


def build_delta(records, bodies_sha, census_sha):
    p = HERE.relative_to(ROOT).as_posix()
    path, report = p+"/bodies.bin", p+"/census.json"
    windows = []
    for i, (rec, a) in enumerate(zip(records, SIZES, strict=True)):
        check(rec["start"] == a and rec["end"] == a+SIZES[a], "record")
        if a == STEP:
            continue
        labels = {VALUE: "serde_json::to_value for round change", SUMMARY: "Block summary to abbreviated JSON"}
        label = "Concise "+NAMES[a]+" drop" if a in NAMES else labels[a]
        windows.append(dict(
            id=WINDOW_PREFIX+format(a, "x"), component="consensus", target="node115",
            dependency="vendored-crates" if a == VALUE else None, label=f"{label} ({hex(a)})",
            start=a, end=a+SIZES[a], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"], length=SIZES[a],
                        body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO "+label,
            boundary_basis="Whole node #115 FDE and STT_FUNC, concise message serializer call chain",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
