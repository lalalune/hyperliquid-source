"""RE-002 #3929. Compare the three timer polls, including tables and unwind edges."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "timer_unwind", HERE.parent / "RE-002-node115-elf-poll-unwind/replay.py")
unwind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unwind)
require = unwind.require
from byte_progress import compare

MODES = {"inline": ("sleep_seconds", 955), "separate": ("wait", 784)}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fields(elf, section):
    rel = elf.get_section_by_name(".rela" + section)
    symbols = elf.get_section(rel["sh_link"])
    for entry in rel.iter_relocations():
        symbol = symbols.get_symbol(entry["r_info_sym"])
        name = symbol.name or elf.get_section(symbol["st_shndx"]).name
        yield dict(offset=entry["r_offset"], kind=entry["r_info_type"],
                   addend=entry["r_addend"], symbol=name)


def extract(directory, mode, variant):
    stem, size = MODES[mode]
    hits = []
    for path in (directory / f"{mode}-{variant}").glob("timer.timer*.o"):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if (sym["st_info"]["type"] != "STT_FUNC"
                        or not sym.name.startswith(f"_ZN5timer{len(stem)}{stem}28_")):
                    continue
                text = elf.get_section(sym["st_shndx"])
                body = text.data()
                require(sym["st_value"] == 0 and sym["st_size"] == len(body),
                        "partial object symbol")
                exceptions = elf.get_section_by_name(".gcc_except_table." + sym.name)
                ro = ".rodata." + sym.name
                jumps = list(fields(elf, ro))
                require(elf.get_section_by_name(ro).data() == bytes(len(jumps)*4)
                        and all(r["kind"] == 2 and r["offset"] == i*4
                                and r["symbol"] == text.name for i, r in enumerate(jumps)),
                        "jump table relocations")
                hits.append((body, dict(symbol=sym.name, size=len(body), sha256=sha(body),
                                        lsda=exceptions.data().hex(), jump_rela=jumps,
                                        relocations=list(fields(elf, text.name)))))
    require(len(hits) == 1, "poll symbol count")
    return hits[0]


def build(directory):
    objects, bodies = {}, b""
    for mode in MODES:
        candidate, obj = extract(directory, mode, "candidate")
        control, old = extract(directory, mode, "control")
        require(len(candidate) == MODES[mode][1] and len(control) < len(candidate),
                "candidate or control extent")
        obj.update(offset=len(bodies), control={k: old[k] for k in ("size", "sha256", "lsda")})
        objects[mode] = obj
        bodies += candidate
    return objects, bodies


def jump_targets(relas, base, native, code, table_offset):
    require(len(native) == 16 and len(relas) == 4, "jump extent")
    targets = []
    for i, (row, (delta,)) in enumerate(zip(relas, struct.iter_unpack("<i", native))):
        target = row["addend"] - 4*i
        require(row["offset"] == base + 4*i and target in code and table_offset + delta == target,
                "jump destination")
        targets.append(target)
    return targets


def verify_body(body, native, rows):
    result = compare(body, native, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    code = unwind.disassemble(body, 0)
    expected = {}
    for pc, insn in code.items():
        if unwind.rip(insn) is not None and insn.disp_size == 4:
            expected[pc+insn.disp_offset] = 2 if insn.mnemonic == "lea" else 9
        elif insn.mnemonic == "call" and insn.imm_size == 4:
            expected[pc+insn.imm_offset] = 4
    require({r["offset"]: r["kind"] for r in rows} == expected, "operand types")
    for r in rows:
        p = r["offset"]
        require(body[p:p+4] == bytes(4), "nonzero object field")
        require(r["addend"] == (12 if p == 0x62 and len(body) == 955 else -4),
                "unexpected addend")
    return result, code


def replay(objects, bodies):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == unwind.lsda.SHA, "node digest")
    sections = {s["name"]: s for s in unwind.lsda.sections(data)}
    fdes = {f["start"]: f for f in unwind.lsda.eh_frame_records(data)[1]}

    def read(name, va, length):
        s = sections[name]
        pos = va - s["address"]
        require(0 <= pos <= s["size"]-length, name)
        begin = s["offset"] + pos
        return data[begin:begin+length]

    dyn = sections[".rela.dyn"]
    relative = {p: d for p, k, d in struct.iter_unpack(
        "<QQq", read(".rela.dyn", dyn["address"], dyn["size"])) if k == 8}
    earlier = json.loads((unwind.HERE / "records.json").read_bytes())
    calls = {r["start"]: {pc: v for pc, _, v, _ in r["calls"]} for r in earlier["records"]}
    old = json.loads((HERE.parent / "RE-012-node115-listen-bind/records.json").read_bytes())
    previous = {r["start"]: r for r in old["supporting"]}
    records = []
    require(len(bodies) == sum(n for _, n in MODES.values()), "source bundle")
    for a in sorted(unwind.POLL):
        mode = "separate" if a == 0x5a2f760 else "inline"
        obj = objects[mode]
        f = fdes[a]
        n, off = f["end"]-a, obj["offset"]
        body, native = bodies[off:off+n], read(".text", a, n)
        require(n == obj["size"] == MODES[mode][1] and sha(body) == obj["sha256"]
                and sha(native) == previous[a]["target_body_sha256"], "body digest")
        require(previous[a]["source_body_sha256"] == obj["control"]["sha256"],
                "control failed to reproduce the archived body")
        result, code = verify_body(body, native, obj["relocations"])
        exception = bytes.fromhex(obj["lsda"])
        require(read(".gcc_except_table", f["lsda"], len(exception)) == exception,
                "exception table")
        sites = unwind.lsda.decode(exception, 0, len(exception))[1]
        unwind.sites_for(code, n, sites)
        refs, tables, edges = [], [], {}
        for r in obj["relocations"]:
            p = r["offset"]
            dest = a+p+4 + struct.unpack_from("<i", native, p)[0]
            target = relative[dest] if r["kind"] == 9 else dest
            if r["kind"] == 4 or (r["kind"] == 9 and native[p-2:p] == b"\xff\x15"):
                pc = p - (1 if r["kind"] == 4 else 2)
                edges[pc] = target
            if r["symbol"] == ".rodata." + obj["symbol"]:
                base = 16*len(tables)
                jumps = jump_targets(obj["jump_rela"][base//4:base//4+4], base,
                                     read(".rodata", dest, 16), code, dest-a)
                tables.append(dict(va=dest, targets=jumps))
            refs.append([p, dest, target])
        require(edges == calls[a] and len(tables)*4 == len(obj["jump_rela"]), "reference set")
        records.append(dict(start=a, end=f["end"], source_offset=off,
                            source_body_sha256=sha(body), target_body_sha256=sha(native),
                            lsda=f["lsda"], references=refs, tables=tables, comparison=result,
                            relocations=obj["relocations"]))
    return dict(target_sha256=sha(data), objects=objects, records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = HERE / "records.json"
    blob = HERE / "bodies.bin"
    if args.builds:
        objects, bodies = build(args.builds[0])
        for directory in args.builds[1:]:
            require(build(directory) == (objects, bodies), "unstable build")
    else:
        require(not args.write, "regeneration requires a build")
        objects, bodies = json.loads(path.read_bytes())["objects"], blob.read_bytes()
    result = replay(objects, bodies)
    if args.write:
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        blob.write_bytes(bodies)
    require(blob.read_bytes() == bodies and result == json.loads(path.read_bytes()), "packet drift")
    print(result["target_sha256"], "builds", len(args.builds))
    for row in result["records"]:
        c = row["comparison"]
        print(hex(row["start"]), c["bytes"], "raw", c["raw_equal_bytes"],
              "non-relocation", c["equal_non_relocation_bytes"], "LSDA", hex(row["lsda"]))


if __name__ == "__main__":
    main()
