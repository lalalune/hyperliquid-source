"""Check the returned test build and its ordinary sibling against 15 complete #115 FDEs."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

BASE = Path("research/work-items")
sys.path.insert(0, str(BASE/"RE-007-risk-ratio-115"))
import replay as r
from replay import W, elf, need, uw


def records(packet, name):
    data = json.loads((BASE/packet/name).read_bytes())
    need(data["target_sha256"] == uw.SHA256, packet)
    return {row["start"]: row for row in data["records"]}


def word(raw, off):
    return struct.unpack_from("<i", raw, off)[0]


def event_pair(build, node, addr, row, name):
    funcs, linked, dynamic, symbols = build
    sym = symbols[addr]
    body, rel, obj = funcs[sym]
    want = node.frame(addr)
    raw = node.body(addr, want["range"])
    pc = linked.symbols[sym]
    code = linked.body(pc, len(body))
    need(name in sym and elf.sha(body) == row["source_body_sha256"], "function")
    need(elf.sha(raw) == row["target_body_sha256"], "reference")
    need(elf.strip(rel) == row["relocations"], "RELA")
    for other in (raw, code):
        need(elf.bp.compare(body, other, elf.strip(rel))["relocation_qualified"], "code")
    for frame in [r.frame(obj, sym), linked.frame(pc)]:
        need(uw.cause(frame, want) in ("equal", "padding"), "unwind")
        need((frame["sites"], frame["filters"]) == (want["sites"], want["filters"]), "LSDA")
    if "target_destinations" in row:
        edges = row["target_destinations"]
    else:
        edges = [edge.get("slot", edge["destination"]) for edge in row["operands"]]
    for field, expected in zip(rel, edges, strict=True):
        off, callee = field["offset"], field["symbol"]
        dest = addr + off + 4 + word(raw, off)
        need(dest == int(expected, 16), "node reference")
        target = pc + off + word(code, off) - field["addend"]
        if dest == r.PLT:
            r.check_plt(linked, target)
            continue
        if field["kind"] == 9:
            target = dynamic[target]
        need(target == linked.symbols[callee], "linked reference")
        if dest == INSERT:
            symbols[INSERT] = callee
    print(hex(addr), len(body), "bytes", len(rel), "RELA", hex(pc), elf.sha(body))


def native(obj, linked, node, row, addr, name):
    table = obj.get_section_by_name(".symtab")
    symbol, = table.get_symbol_by_name(name)
    section = obj.get_section(symbol["st_shndx"])
    body = section.data()
    raw = node.body(addr, node.frame(addr)["range"])
    pc = linked.symbols[name]
    code = linked.body(pc, linked.frame(pc)["range"])
    need(len(raw) == len(body) == len(code), "native extent")
    need(uw.cause(linked.frame(pc), node.frame(addr)) == "equal", "native unwind")
    need(elf.sha(body) == row["unlinked_sha256"] and elf.sha(raw) == row["sha256"], "native hash")
    witness, = row["builds"]
    need(witness["symbol"] == name, "native symbol")
    rela = obj.get_section_by_name(".rela" + section.name)
    fields = witness["fields"]
    covered = set()
    entries = sorted(rela.iter_relocations(), key=lambda entry: entry["r_offset"])
    for entry, (off, kind, sym, dest, addend) in zip(entries, fields, strict=True):
        need((off, kind, addend) == (entry["r_offset"], entry["r_info_type"], entry["r_addend"]), "field")
        ref = table.get_symbol(entry["r_info_sym"])
        need((ref.name or obj.get_section(ref["st_shndx"]).name) == sym, "native binding")
        need(word(raw, off) == (dest if kind == 22 else dest + addend - addr - off), "placement")
        covered.update(range(off, off + 4))
    # MOV->LEA and TLS relaxation bytes must agree with the target as linked.
    need(all(code[i] == raw[i] for i in range(len(raw)) if i not in covered), "linked native")
    print(hex(addr), len(body), "bytes", len(fields), "RELA", len(body)-len(covered), "outside", name)


SINK = 0x4524E40
INSERT = 0x3CDED00


def main():
    node = uw.load_target()
    print("node #115", uw.SHA256)
    sink = records("RE-001-node115-overflow-event-identity", "windows.json")[SINK]
    insert = records("RE-001-node115-foundation-l1map-insert-inlined", "records.json")[INSERT]
    jemalloc = records("RE-002-node115-jemalloc-source-link", "linked-comparison.json")
    archive, = sorted((W/"real-deps/release/build").glob("tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a"))
    native_obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, "jemalloc.pic.o"])))
    # Only the observer role and source positions change in the alternate build.
    r.HERE = (W/"real").resolve()
    r.GOT[r.SINK] = SINK, "14overflow_event14overflow_event17h"
    r.LOCATIONS[r.QTY] = (*r.LOCATIONS[r.QTY][:-2], 16, 17)
    directory = W/"linked"
    for name in ("collector", "fixtures"):
        print(name)
        build = r.load_build(directory, name)
        funcs, linked, _, syms = build
        for obj in sorted(directory.glob(name+".node115_overflow_event.*.rcgu.o")):
            for symbol, (body, fields) in elf.functions(obj.read_bytes()).items():
                need(symbol not in funcs, "duplicate event symbol")
                funcs[symbol] = body, fields, obj
        for addr, edges in r.EDGES.items():
            _, body, fields, _ = r.check_build(build, addr, node.frame(addr), False)
            raw = node.body(addr, len(body))
            r.validate(addr, body, elf.resolve(fields, raw, addr), raw)
            for field, dest in zip(fields, edges, strict=True):
                if dest == r.SINK:
                    need(syms.setdefault(SINK, field["symbol"]) == field["symbol"], "recorder mismatch")
            print(hex(addr), len(body), "bytes", len(fields), "RELA", elf.sha(body))
        event_pair(build, node, SINK, sink, r.GOT[r.SINK][1])
        event_pair(build, node, INSERT, insert, "L1Map$LT$K$C$V$GT$6insert17h")
        for addr, symbol in r.GOT.values():
            if symbol.startswith("_rjem"):
                native(native_obj, linked, node, jemalloc[addr], addr, symbol)


if __name__ == "__main__":
    main()
