"""Extract the eight compiler models and a signed PC32 jump table, without a target ELF."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-009-i3910-row-link")
from extract import one, require, section, sha, shortened

VALUE = {80: "EvmBlockWire", 427: "SpecFromIterNested",
         429: "block..BlockBody", 446: "block..BlockBody", 1056: "EthereumTxEnvelope"}
MAP = {388: "UniqueMap", 411: "DropGuard", 430: "UniqueMap"}


def constant(elf, name):
    s = elf.get_section_by_name(name)
    require(s is not None, "missing compiler constant "+name)
    return s.data()


def rels(elf, name):
    table = elf.get_section_by_name(".rela"+name)
    syms = elf.get_section(table["sh_link"])
    for r in table.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        yield r["r_offset"], s.name or elf.get_section(s["st_shndx"]).name, r["r_info_type"], r["r_addend"]


def diagnostic(elf, obj):
    names = {off: name for off, name, _, _ in obj["fields"]}
    jump, text, loc = [names[i] for i in (27, 749, 756)]
    require(constant(elf, jump) == bytes(16), "unplaced table")
    labels = []
    for off, name, kind, add in rels(elf, jump):
        require(off == len(labels)*4 and name == ".text."+obj["symbol"] and kind == 2,
                "jump-table relocation")
        labels.append(add-off)
    require(len(labels) == 4, "table arity")
    message = constant(elf, text)
    addr, source, k, add = one(rels(elf, loc))
    require(addr == 0 and add >= 0 and k == 1, "file pointer")
    filename = constant(elf, source)[add:].split(b"\0", 1)[0]
    ptr, size, line, col = struct.unpack("<QQII", constant(elf, loc))
    require(ptr == 0 and size == len(filename), "source location size")
    return dict(labels=labels, message=message.hex(), filename=filename.decode(), line=line, column=col)


def stable(obj):
    result = shortened(obj)
    # The distance from the FDE to its verified CIE depends on object layout.
    f = bytearray.fromhex(result["fde"])
    f[4:8] = bytes(4)
    result["fde"] = f.hex()
    aliases = {}
    for row in result["fields"]:
        name = row[1]
        if ".Lanon." in name:
            check = re.match(r"^(.+)\.\.Lanon\.[a-f0-9]{32}\.\d+(?:\.llvm\.\d+)?$", name)
            require(check is not None, "anonymous constant")
            row[1] = aliases.setdefault(name, check.group(1)+".constant"+str(len(aliases)))
        row[1] = row[1].removeprefix(".text.")
    return result


def map_children(root):
    """Resolve the full, unshortened map helper symbols across both objects."""
    functions = {}
    for path in sorted((root/"maps").glob("*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or s["st_size"] not in (388, 411, 430, 938, 231, 186, 298):
                    continue
                sec = elf.get_section(s["st_shndx"])
                require(s["st_value"] == 0 and len(sec.data()) == s["st_size"]
                        and sec.name == ".text."+s.name, "map function section")
                fields = {k: (name.removeprefix(".text."), kind, add) for k, name, kind, add in rels(elf, sec.name)}
                require(s.name not in functions, "duplicate map symbol")
                functions[s.name] = (sec.data(), fields)
    def symbol(size):
        return one(name for name, (b, _) in functions.items() if len(b) == size)
    def child(n, off):
        name, kind, add = functions[symbol(n)][1][off]
        require((kind, add) == (4, -4) and name in functions, "map symbol edge")
        return name
    require(child(430, 412) == symbol(411), "iterator to guard")
    names = {"dying": child(430, 26), "inner_iter": child(430, 147),
             "inner_slices": child(430, 289), "pair_item": child(388, 365)}
    require(all(child(n, o) == child(430, o) for n in (411, 430) for o in (26, 147, 158, 289, 300)),
            "guard continuation")
    names["alternative"] = one(name for name, (b, _) in functions.items()
                               if len(b) == 938 and name != names["dying"])
    require(all("10dying_next" in names[k] for k in ("dying", "alternative")), "dying_next variants")
    result = {}
    for key, name in names.items():
        body, fields = functions[name]
        require(all(add == -4 and body[off:off+4] == bytes(4)
                    for off, (_, _, add) in fields.items()), "map helper field")
        result[key] = dict(body=body.hex(), offsets=sorted(fields))
    return result


def capture(root):
    found = {}
    collectors, children = [], {}
    for directory, glob, names in [(root/"release/deps", "block_join-*.o", VALUE),
                                   (root/"maps", "*.rcgu.o", MAP)]:
        for path in sorted(directory.glob(glob)):
            if names is VALUE and ".block_join." not in path.name and ".node115_archive_block-" not in path.name:
                continue
            with path.open("rb") as f:
                if f.read(4) != b"\x7fELF":
                    continue
                f.seek(0)
                elf = ELFFile(f)
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    n = sym["st_size"]
                    if sym["st_info"]["type"] != "STT_FUNC":
                        continue
                    if names is VALUE and n == 194:
                        body = elf.get_section(sym["st_shndx"])
                        if body.name == ".text."+sym.name and len(body.data()) == n:
                            children[sym.name] = (sha(body.data()), {
                                off: name.removeprefix(".text.") for off, name, _, _ in rels(elf, body.name)})
                    if n not in names or names[n] not in sym.name:
                        continue
                    raw = section(elf, sym)
                    obj = stable(raw)
                    if n == 427:
                        collectors.append({off: ref.removeprefix(".text.") for off, ref, _, _ in raw["fields"]})
                    if n == 1056:
                        children[sym.name] = (sha(bytes.fromhex(raw["body"])), {})
                        obj["diagnostic"] = diagnostic(elf, raw)
                    print(n, path.name, sha(path.read_bytes()), sha(bytes.fromhex(obj["body"])))
                    if str(n) in found:
                        require(found[str(n)] == obj, "inconsistent compiler copies "+str(n))
                    found[str(n)] = obj
    require(set(map(int, found)) == VALUE.keys() | MAP.keys(), "compiler models "+str(list(found)))
    for edges in collectors:
        wire = one({edges[i] for i in (295, 380, 409)})
        vec = edges[390]
        wire_hash, _ = children[wire]
        vec_hash, nested = children[vec]
        drop = one({nested[i] for i in (49, 145)})
        require(wire_hash == "534c6dfff25512f733d63192e5f703146246d3ad2fed4211152a541d2f4c4f9e"
                and vec_hash == "7812671b98028b93e3e183197ad8aed338b338c40f6e495584b428ad9295ad43"
                and children[drop][0] == sha(bytes.fromhex(found["1056"]["body"])), "collector children")
        print("PASS full collector symbols to two 194-byte children", wire_hash, vec_hash)
    found["430"]["helpers"] = map_children(root)
    return found


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    result = capture(args.root)
    dest = ROOT/"objects.json"
    if args.record:
        dest.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    require(result == json.loads(dest.read_bytes()), "object replay")
    print("PASS eight compiler models, including FDE programs, LSDA and four jump labels")
