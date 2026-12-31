"""RE-008 #3926. Trace the timeout producer through its Rayon method."""
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re008-timeout-producer-"
SPLIT, TREE, COLLECT = 0x4da8e80, 0x51f57d0, 0x5b772f0
LENGTH = {SPLIT: 160, TREE: 110}
SITES = {SPLIT: {0x1d: TREE}, TREE: {0x61: COLLECT}}

if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent/"RE-008-node115-validator-weight-folds"))
    from census import check, sha, u32, relocs, destination, byte_progress, fde_extents, SHA


def functions(folder):
    funcs = {}
    for path in sorted(folder.glob("producer.producer.*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                continue
            sec = obj.get_section(sym["st_shndx"])
            name = sym.name
            check(sec.name == ".text."+name and not sym["st_value"] and
                  sec["sh_size"] == sym["st_size"] and name not in funcs, name)
            funcs[name] = obj, sec
    return funcs


def split_name(funcs):
    name, = [n for n in funcs if "L1Map" in n and "7entries17h" in n]
    return name


def extract(folder):
    funcs = functions(folder)
    names = {SPLIT: split_name(funcs)}
    builds = {}
    for a in LENGTH:
        name = names[a]
        obj, sec = funcs[name]
        body = sec.data()
        (r, _, target), = relocs(obj, sec)
        off = r["r_offset"]
        end = SITES[a][off]
        callee = target.removeprefix(".text.")
        stem = "rayon11collections9btree_map" if a == SPLIT else "vec..spec_from_iter..SpecFromIter"
        method = "13into_par_iter17h" if a == SPLIT else "9from_iter17h"
        check(callee in funcs and stem in callee and method in callee, callee)
        names[end] = callee
        check(r["r_info_type"] == 4 and r["r_addend"] == -4 and
              body[off-1:off+4] == b"\xe8"+bytes(4), "call relocation")
        rows = [dict(offset=off, width=4, type=4, addend=-4, symbol=target, endpoint=hex(end))]
        section = obj.get_section_by_name(".eh_frame")
        pc, = [r["r_offset"] for r, _, n in relocs(obj, section)
               if n.removeprefix(".text.") == name and r["r_info_type"] == 2 and not r["r_addend"]]
        frames = section.data()
        cie = pc-4-u32(frames, pc-4)
        check(obj.get_section_by_name(".gcc_except_table."+name) is None, "unexpected LSDA")
        builds[a] = (name, body, rows, frames[cie:cie+4+u32(frames, cie)],
                     frames[pc-8:pc-4+u32(frames, pc-8)], b"")
    return builds, funcs[names[COLLECT]][1].data()


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(a, size):
        off, = elf.address_offsets(a, size)
        return data[off:off+size]

    index = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    check(index[0x5960390]["end"] == 0x59608a8 and index[0x564b510]["end"] == 0x564b5e4,
          "TC check and dispatch FDEs")
    for va, end in [(0x5960750, SPLIT), (0x5960785, 0x564b510)]:
        insn = read(va, 5)
        check(insn[0] == 0xe8 and destination(insn, va, 1) == end, "TC edge")
        print(hex(va), insn.hex(), "->", hex(end))
    check(read(0x5960748, 8) == bytes.fromhex("488d7c24504c89fe") and
          read(0x5960755, 20) == bytes.fromhex("0f104424500f104c24600f114c24280f11442418"),
          "result slot and both halves")
    print("handoff", read(0x596073a, 80).hex())
    builds, vec = extract(folder/"first"/"normal")
    check((builds, vec) == extract(folder/"second"/"normal"), "two builds")
    for mode, size in [("narrow", 164), ("low", 94), ("high", 238)]:
        bodies = []
        for run_dir in ("first", "second"):
            funcs = functions(folder/run_dir/mode)
            bodies.append(funcs[split_name(funcs)][1].data())
        check(bodies[0] == bodies[1] and len(bodies[0]) == size != LENGTH[SPLIT], mode)
        print(mode, size, sha(bodies[0]))
    check(index[COLLECT]["end"] == COLLECT+768 and len(vec) == 271, "collector gap")
    print("unmatched", hex(COLLECT), len(vec), sha(vec), 768, sha(read(COLLECT, 768)))

    records, bodies = [], bytearray()
    for a, size in LENGTH.items():
        fde = index[a]
        name, body, rows, cie, frame, lsda = builds[a]
        check(text["sh_addr"] <= a < fde["end"] == a+size <= text["sh_addr"]+text["sh_size"]
              and len(body) == size, "extent")
        target = read(a, size)
        stats = byte_progress.compare(body, target, rows)
        check(stats["relocation_qualified"], stats)
        print(hex(a), hex(a+size), name, sha(body), sha(target), stats)
        print("raw target", target.hex())
        placed = bytearray(body)
        for r in rows:
            off = r["offset"]
            end = int(r["endpoint"], 16)
            check(destination(target, a, off) == end, "target endpoint")
            struct.pack_into("<i", placed, off, end+r["addend"]-a-off)
            print(hex(a+off), r["type"], r["symbol"], hex(end))
        check(placed == target, "placement")
        tc = read(fde["cie"], len(cie))
        tf = read(fde["fde"], 4+u32(read(fde["fde"], 4), 0))
        k = 17
        check(tc == cie and
              frame[12:17] == tf[12:17] and frame[k:].rstrip(b"\0") == tf[k:].rstrip(b"\0") and
              fde["lsda"] is None, "CFI")
        print("placed", sha(placed), "FDE", hex(fde["fde"]), "CFI", frame[k:].hex(), "LSDA", lsda.hex() or "-")

        def agrees(candidate):
            return (len(candidate) == size and
                    byte_progress.compare(body, candidate, rows)["relocation_qualified"] and
                    all(destination(candidate, a, off) == end for off, end in SITES[a].items()))

        check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\0"), "extent controls")
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            check(not agrees(bad), i)
        records.append(dict(start=a, end=a+size, fde=fde, units=4,
                            symbol=name, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rows, comparison=stats))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS timeout producer and Rayon tree iterator, two builds, checked 270 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (va, what) in enumerate([(SPLIT, "Timeout signature parallel producer"),
                                      (TREE, "Rayon shared BTreeMap iterator for timeout signatures")]):
        rec = records[i]
        if rec["start"] != va or rec["end"] != va+LENGTH[va]:
            raise ValueError("candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            dependency="vendored-crates" if va == TREE else None,
            label=f"{what} ({hex(va)})",
            start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"],
                        length=LENGTH[va], body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 timeout map with Rayon 1.10.0",
            boundary_basis="Complete node #115 .text FDE and STT_FUNC, timeout verifier call chain",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
