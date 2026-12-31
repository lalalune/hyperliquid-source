"""Rebuild and place the archive point task's Tokio output slot, statically."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-archive-tx-placement"))
from check import addresses, one, require, SHA, sha, word
from visitor import compare, data, function, read, rows, secs

WINDOW_PREFIX = "node115-storage-point-output-2b16f30"
START, N = 0x2b16f30, 375
PEER, STAGE = 0x2b16880, 0x2ab3c40


def label(name):
    name = re.sub(r'17h[0-9a-f]{16}E(\.llvm\.\d+)?$', '', name)
    return re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', name)


def compiled(directory):
    with (directory/"release/block-join").open("rb") as f:
        elf = ELFFile(f)
        dyn = {r["r_offset"]: r["r_addend"] for r in
               elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}
        section = elf.get_section_by_name(".data.rel.ro")
        ptr = section.data()
        table, = [a for a in dyn if section["sh_addr"] <= a <= section["sh_addr"]+len(ptr)-80
                  and all(a+i*8 in dyn for i in range(7))
                  and struct.unpack_from("<QQQ", ptr, a+56-section["sh_addr"]) == (1056, 32, 48)]
        funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and "3raw15try_read_output" in s.name]
        point = one(s.name for s in funcs if s["st_value"] == dyn[table+24] and s["st_size"] == N)
        peer = one(s.name for s in funcs if s["st_size"] == 226)
        return point, peer


def source_data(deps, refs):
    for path in deps.glob("*.rcgu.o"):
        with path.open("rb") as f:
            elf = ELFFile(f)
            loc = elf.get_section_by_name(refs[0xf5][0])
            if loc:
                msg = elf.get_section_by_name(refs[0xee][0]).data()
                length, line, col = struct.unpack_from("<QII", loc.data(), 8)
                reloc = elf.get_section_by_name(".rela"+loc.name)
                r = one(reloc.iter_relocations())
                require((r["r_offset"], r["r_info_type"]) == (0, 1), "file RELA")
                sym = elf.get_section(reloc["sh_link"]).get_symbol(r["r_info_sym"])
                off = sym["st_value"] + r["r_addend"]
                path = elf.get_section(sym["st_shndx"]).data()[off:off+length]
                require(path.endswith(b"src/runtime/task/core.rs") and (line, col) == (422, 22),
                        "Tokio 1.52.3 Location")
                return msg
    raise ValueError("missing panic Location")


def edge(start, body, off):
    return start + off + 4 + word(body, off)


def rebuild(directory):
    deps = directory/"objects"
    point, peer = compiled(directory)
    dyn, stub = addresses(data, secs)
    require(dyn[0x6449528] == ("relative", START) and dyn[0x6449510] == ("relative", 0x2b2be60)
            and read(0x6449548, 24) == struct.pack("<QQQ", 1056, 32, 48), "point task table")
    require(dyn[0x64494d8] == ("relative", PEER), "range table")
    refs, target, body = compare(deps, point, START, N)
    sibling, other, _ = compare(deps, peer, PEER, 226)
    stage, result = refs[0x165][0], refs[0xc2][0]
    require("async_reader..block" in stage and "ReaderError" in result, "drop symbols")
    calls, cleanup, _ = compare(deps, stage, STAGE, 236)
    require(calls[0xb3] == refs[0xc2] and cleanup[0xb2] == 0xe9, "result tail transfer")
    result_va = edge(STAGE, cleanup, 0xb3)
    require(result_va == 0x2a978d0 and len(function(deps, result)[0]) == 58, "result negative")
    fdes = {r["start"]: r["fde"] for r in rows}
    require(word(read(fdes[result_va]+12, 4), 0) == 792, "result target length")
    memcpy = one(k for k, v in dyn.items() if v == ("glob", "memcpy"))
    message = source_data(deps, refs)
    require(message == b"JoinHandle polled after completion", "panic bytes")
    bindings = {}
    for off in (0x13, 0x8d, 0x94, 0x9f, 0xbc, 0xde):
        bindings[sibling[off]] = (edge(PEER, other, off), f"range+{off:#x}")
    bindings[calls[0x63]] = (edge(STAGE, cleanup, 0x63), "stage+0x63")
    bindings[calls[0xb3]] = (result_va, "stage+0xb3")
    bindings[("memcpy", 9, -4)] = (memcpy, "GLOB_DAT")
    bindings[(stage, 4, -4)] = (STAGE, "registered point stage")
    require(bindings[("_Unwind_Resume", 4, -4)][0] == stub, "unwind PLT")
    require(read(bindings[refs[0xee]][0], 34) == message, "panic message")
    loc = bindings[refs[0xf5]][0]
    require(read(loc+8, 16) == struct.pack("<QII", 68, 427, 22) and
            read(dyn[loc][1], 68).endswith(b"src/runtime/task/core.rs"), "target Location")
    placed = bytearray(body)
    fields = []
    for off, ref in sorted(refs.items()):
        sym, kind, add = ref
        address, witness = bindings[ref]
        require(add == -4, "addend")
        struct.pack_into("<i", placed, off, address+add-START-off)
        fields.append(dict(offset=off, symbol=label(sym), type=kind, addend=add,
                           witness=witness, destination=hex(address),
                           slot=dyn[address] if kind == 9 else None))
    require(len(fields) == 15 and placed == target, "full placement")
    for field in fields:
        bad = placed.copy()
        off = field["offset"]
        struct.pack_into("<i", bad, off, word(bad, off)+1)
        require(bad != target, "bad displacement")
    for off in range(N):
        bad = placed.copy()
        bad[off] ^= 1
        require(bad != target, "corruption")
    _, _, fde, lsda = function(deps, point)
    pos = fdes[START]
    print("point 315/375 raw, 315/315 outside fields, placed 375/375")
    print("Location 422:22 vs 427:22, result 58 vs 792")
    print("PASS slot +24, shifted bounds, truncation, 15 field mutations, 375 bit flips")
    return dict(start=START, end=START+N, source_offset=0, source_body_sha256=sha(placed),
                target_sha256=sha(target), unplaced=body.hex(), fields=fields,
                differences=[i for i in range(N) if body[i] != target[i]],
                fde=hex(pos), cfi=fde[21:].hex(), lsda=hex(pos+17+word(read(pos+17, 4), 0)),
                lsda_hex=lsda.hex()), bytes(placed)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row["source_body_sha256"] == bodies_sha, "placed body")
    p = HERE.relative_to(ROOT).as_posix()
    b, c = p+"/bodies.bin", p+"/census.json"
    w = dict(id=WINDOW_PREFIX, component="storage", target="node115", dependency="vendored-crates",
             start=START, end=START+N, label="Tokio point archive try_read_output (0x2b16f30)",
             source_kind="Tokio 1.52.3, rustc 1.95.0, placed object RELA fields",
             evidence=c, target_body_sha256=row["target_sha256"],
             boundary_basis="Complete FDE, STT_FUNC, task table, CFI and LSDA",
             source=dict(path=b, offset=0, length=N, encoding="binary", body_sha256=bodies_sha))
    return dict(windows=[w], evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())["shards"], "shard")
    register(HERE)
    doc = json.loads(index.read_bytes())
    row, = [w for w in doc["windows"] if w["id"] == WINDOW_PREFIX]
    doc["windows"].remove(row)
    storage = json.loads(shard.read_bytes())
    storage["windows"].append(row)
    shard.write_text(json.dumps(storage, separators=(",", ":"), sort_keys=True)+"\n")
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("suffix", choices=("a", "b"))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    row, code = rebuild(ROOT/f"work/output-{args.suffix}")
    doc = dict(target_sha256=SHA, records=[row])
    for name, content in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()
