"""#115 ReferenceOracle JSON cleanup. Only the core drop receives a window."""
import json
import re
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

HERE = Path(__file__).resolve().parent
DROP = 0x1db52c0
PARENT = 0x1f053d0
FREE = 0x64df4a0
BINDINGS = (
    (0x1a, 0x247ce70, "8BTreeMap", "19MedianStreamTracker"),
    (0x24, 0x24fb480, "8VecDeque", "19MedianStreamTracker"),
    (0x40, FREE, "sdallocx"),
    (0xa6, FREE, "sdallocx"),
    (0xd7, 0x2441210, "4Time", "10dying_next"),
    (0x13b, FREE, "sdallocx"),
    (0x167, 0x24500a0, "27ReferenceOracleConfigChange", "10dying_next"),
    (0x18f, 0x2471a30, "8BTreeMap", "11ErrDurGuard"),
    (0x1b6, FREE, "sdallocx"),
    (0x1e1, FREE, "sdallocx"),
    (0x1ef, 0x1db6a80, "13drop_in_place", "4Time"),
    (0x202, 0x1db8050, "13drop_in_place", "22ReferenceOracleConfigs"),
    (0x20e, 0x1db5290, "13drop_in_place", "11ErrDurGuard"),
    (0x216, 0x63f0a50, "_Unwind_Resume"),
    (0x21c, 0x64df4c0, "16panic_in_cleanup"),
)


def build(directory):
    by_name = {}
    for path in sorted(directory.glob("target/release/deps/json_struct_readers-*.rcgu.o")):
        data = path.read_bytes()
        if data.startswith(b"\x7fELF"):
            for name, (code, fields) in elf.functions(data).items():
                by_name.setdefault(name, []).append((code, fields, path))
    def pick(name, caller=None):
        copies = by_name[name]
        choices = [c for c in copies if c[2] == caller] or copies
        need(all(c[:2] == choices[0][:2] for c in choices), "ambiguous definition")
        return choices[0]
    reader, = [s for s in by_name if "15ReferenceOracleNt" in s and "18deserialize_struct" in s]
    body, fields, obj = pick(reader)
    call, = [r for r in fields if "13drop_in_placeNt" in r["symbol"]
             and "19json_struct_readers15ReferenceOracleE" in r["symbol"]]
    name = call["symbol"].removeprefix(".text.")
    code, rel, path = pick(name, obj)
    need("4core3ptr13drop_in_place" in name and body[call["offset"]-1] == 0xe8, "reader drop")
    helpers = []
    for index in (0, 1, 4, 6, 7, 10, 11, 12):
        sym = rel[index]["symbol"].removeprefix(".text.")
        child, reloc, origin = pick(sym, path)
        helpers.append((index, child, reloc, frame(origin, sym)))
    return (name, code, rel, frame(path, name), body, fields, frame(obj, reader), helpers)


def place(code, fields):
    out = bytearray(code)
    for r, (i, va, *tokens) in zip(fields, BINDINGS, strict=True):
        need((r["offset"], r["width"], r["kind"], r["addend"]) ==
             (i, 4, 9 if va in (FREE, 0x64df4c0) else 4, -4), "RELA")
        need(code[i:i+4] == bytes(4) and all(t in r["symbol"] for t in tokens), "symbol")
        struct.pack_into("<i", out, i, va-DROP-i-4)
    return bytes(out)


def stable(record):
    # Preserve the crate and ThinLTO alias partitions across checkout roots.
    ids = {}
    def token(match):
        ident = match.group()
        return "#" + str(ids.setdefault(ident, len(ids))) + "#"
    def visit(obj):
        if isinstance(obj, list):
            return [visit(x) for x in obj]
        if isinstance(obj, dict):
            return {k: re.sub(r"Cs[A-Za-z0-9]+_(?=19json_struct_readers|9small_map)|\.llvm\.\d+$", token, v)
                    if k == "symbol" else visit(v) for k, v in obj.items()}
        return obj
    return visit(json.loads(record))


def main(root, write):
    t, node = elf.Target(), uw.load_target()
    print("node #115", elf.TARGET_SHA256, "python", sys.version.split()[0],
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    first = build(root/"a")
    need(first == build(root/"b"), "two builds")
    name, code, rel, obj, body, fields, reader, helpers = first
    parent = t.read(PARENT, t.fde_extent(PARENT))
    need((len(parent), len(body), len(fields)) == (8156, 8083, 134), "reader extent")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    sites = [i.address for i in md.disasm(parent, PARENT)
             if i.mnemonic == "call" and i.op_str == hex(DROP)]
    need(sites == [PARENT+0xf32], "caller")
    print("reader", hex(PARENT), len(parent), elf.sha(parent), "object", len(body), elf.sha(body))
    print("UNMATCHED reader", len(fields), "fields, LSDA rows", len(reader["sites"]),
          len(node.frame(PARENT)["sites"]), "call", hex(sites[0]), parent[0xf25:0xf44].hex())
    print("reader source", body.hex())
    print("reader target", parent.hex())
    raw = t.read(DROP, t.fde_extent(DROP))
    need(len(code) == len(raw) == 544 and place(code, rel) == raw, "complete placement")
    metrics = elf.bp.compare(code, raw, elf.strip(rel))
    need(metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 493, "text")
    print("drop_in_place<ReferenceOracle>", len(code), "raw 493, outside", metrics["equal_non_relocation_bytes"])
    print("source", code.hex())
    print("target", raw.hex())
    dst = node.frame(DROP)
    print("FDE", hex(dst["fde"]), "LSDA", hex(dst["lsda_va"]))
    keys = ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters")
    for key in keys:
        need(obj[key] == dst[key], key)
        print(key, obj[key].hex() if isinstance(obj[key], bytes) else obj[key])
    sec = t.secs[".rela.dyn"]
    ptr = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for addr, value in ((FREE, 0x635de30), (0x64df4c0, 0x1680cab)):
        need(ptr[addr] == value, "GOT")
        print("RELATIVE", hex(addr), hex(value))
    with elf.TARGET.open("rb") as stream:
        f = ELFFile(stream)
        slot = 0x63f0a56 + struct.unpack_from("<i", elf.rodata(t, 0x63f0a50, 6), 2)[0]
        entry, = [r for r in f.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        sym = f.get_section_by_name(".dynsym").get_symbol(entry["r_info_sym"]).name
        need(sym == "_Unwind_Resume" and entry["r_info_type"] == 7, "unwind")
        print("JUMP_SLOT", hex(slot), sym)
    bound = {r["symbol"].removeprefix(".text."): link[1] for r, link in zip(rel, BINDINGS, strict=True)}
    need(len(bound) == 11, "bindings")
    for index, child, rows, child_frame in helpers:
        va = BINDINGS[index][1]
        captured = t.read(va, t.fde_extent(va))
        stats = elf.bp.compare(child, captured, elf.strip(rows)) if len(child) == len(captured) else {}
        need(bool(stats.get("relocation_qualified")) == (index not in (4, 6, 7)), "helper")
        print(hex(va), len(child), len(captured), "outside differences",
              len(stats["non_relocation_difference_offsets"]) if stats else "unequal extents")
        print("source", child.hex())
        print("target", captured.hex())
        if stats.get("relocation_qualified"):
            need(all(child_frame[k] == node.frame(va)[k] for k in keys), "helper unwind")
            for row in elf.resolve(rows, captured, va):
                n = row["symbol"].removeprefix(".text.")
                if n in bound:
                    need(int(row["resolved"], 16) == bound[n], "shared call")
                    print("shared", hex(va), hex(row["offset"]), row["resolved"])
    mask = {i for r in rel for i in range(r["offset"], r["offset"]+4)}
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        need(elf.bp.compare(code, bytes(bad), elf.strip(rel))["relocation_qualified"] == (i in mask)
             and bad != place(code, rel), "bit control")
    for i in range(len(rel)):
        bad = [dict(r) for r in rel]
        bad[i]["symbol"] = "different"
        try:
            place(code, bad)
        except ValueError:
            continue
        raise ValueError("wrong symbol accepted")
    for delta in (-1, 1):
        need(t.read(DROP+delta, len(raw)) != place(code, rel), "shift")
    print("rejected 544 mutations, 15 wrong symbols and both shifts")
    row = dict(start=DROP, end=DROP+544, target="node115", sha256=elf.TARGET_SHA256,
               symbol=name, relocations=elf.resolve(rel, raw, DROP), source_body_sha256=elf.sha(code),
               target_body_sha256=elf.sha(raw), **metrics)
    record = (json.dumps({hex(DROP): row}, indent=2, sort_keys=True)+"\n").encode()
    for filename, data in [("drop.bin", code), ("records.json", record)]:
        if write:
            (HERE/filename).write_bytes(data)
        saved = (HERE/filename).read_bytes()
        if filename == "records.json":
            need(stable(saved) == stable(data), filename)
        else:
            need(saved == data, filename)
        print(filename, elf.sha(saved))


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
