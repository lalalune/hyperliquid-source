"""Read compiler ET_REL objects and genuine --emit-relocs linker output. No fixture is run."""
from collections import defaultdict
import io
import re
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

from replay import HERE, SHA, SAME, check_link, digest, history, refs, require, score, verify


def load_objects(folder):
    objects = {}
    for path in sorted(folder.glob("*.o")):
        data = path.read_bytes()
        if "no-opt" in path.name or data[:4] != b"\x7fELF" or struct.unpack_from("<HH", data, 16) != (1, 62):
            continue
        objects[path.name] = refs.uc.Object(data), digest(data)
    return objects


def resolve_object(record, objects, ordinal):
    """Verify ET_REL function extent, symbol, code, field locations and addends before processing the linker."""
    candidates = []
    for fn, (obj, sha) in objects.items():
        for names, sec, start, size in obj.functions():
            if size != record["bytes"]:
                continue
            exact = [n for n in names if refs.plain(n) == record["symbol"]]
            if not exact:
                continue
            body, masks = obj.body(sec, start, size)
            if digest(body) != record["sha256"]:
                continue
            require(list(masks) == [(f["offset"], 4) for f in record["fields"]], "field inventory")
            rels = {}
            for site, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
                if not start <= site < start+size:
                    continue
                name, _, index, _, _ = obj.syms[idx]
                label = obj.text(name) if name else obj.section_name(index)
                rels[site-start] = [kind, label, addend]
            candidates.append((body, rels, {"object": fn, "object_sha256": sha, "symbol": exact[0]}))
    require(ordinal < len(candidates), "unmatched compiler instance")
    return candidates[ordinal]


def unpack(data, off):
    return struct.unpack_from("<i", data, off)[0]


class Executable:
    """Read the ELF once. For every function field check its actual link recipient on the compiler side."""
    def __init__(self, path):
        data = path.read_bytes()
        self.digest = digest(data)
        self.elf = elf = ELFFile(io.BytesIO(data))
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN", "x86-64 PIE required")
        self.funcs, self.entries = defaultdict(list), defaultdict(list)
        self.text = elf.get_section_by_name(".text")
        self.code = self.text.data()
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                address = sym["st_value"]
                self.funcs[sym.name, sym["st_size"]].append(address)
                self.entries[address].append((sym.name, sym["st_size"]))
        rel = elf.get_section_by_name(".rela.text")
        self.names = elf.get_section(rel["sh_link"])
        self.rels = {r["r_offset"]: r for r in rel.iter_relocations()}
        dyn = elf.get_section_by_name(".rela.dyn")
        imports = elf.get_section(dyn["sh_link"])
        self.got = {r["r_offset"]: [r["r_info_type"], r["r_addend"], imports.get_symbol(r["r_info_sym"]).name]
                    for r in dyn.iter_relocations()}
        plt = elf.get_section_by_name(".rela.plt")
        self.plt = {r["r_offset"]: imports.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()}

    def text_at(self, address, size):
        pos = address-self.text["sh_addr"]
        require(0 <= pos <= len(self.code)-size, "linked code range")
        return self.code[pos:pos+size]

    def read(self, record, objects, ordinal):
        body, rels, info = resolve_object(record, objects, ordinal)
        size = len(body)
        start, = self.funcs[info["symbol"], size]
        raw = self.text_at(start, size)
        fields = []
        require([p-start for p in sorted(self.rels) if start <= p < start+size] == sorted(rels), "link coverage")
        for f in record["fields"]:
            off, kind = f["offset"], f["kind"]
            entry = self.rels[start+off]
            require(kind == entry["r_info_type"] == rels[off][0], "link kind")
            sym = self.names.get_symbol(entry["r_info_sym"])
            add = entry["r_addend"]
            val = sym["st_value"]
            line = dict(offset=off, kind=kind, object_symbol=rels[off][1], object_addend=rels[off][2],
                        name=sym.name, value=val, addend=add)
            site = start+off+4+unpack(raw, off)
            want = val+add+4
            if kind == 9:
                typ, addr, imp = self.got[site]
                require((typ == 8 and addr == want) or (typ == 6 and imp == sym.name), "GOT resolution")
                line["got"] = [site, typ, addr, imp]
                to = addr
            elif kind == 4 and not val:
                plt = self.elf.get_section_by_name(".plt")
                at = site-plt["sh_addr"]
                stub = plt.data()[at:at+6]
                require(stub[:2] == b"\xff\x25", "PLT transfer")
                cell = site+6+unpack(stub, 2)
                require(self.plt[cell] == sym.name, "PLT symbol")
                line["plt"] = [site, cell, sym.name]
                to = 0
            else:
                require(kind in (2, 4) and site == want, "direct operand")
                to = site
            ref = f["compiled"]
            if "function" in ref:
                dest = to-f["delta"]
                options = self.entries[dest]
                require(any(n == ref["size"] for _, n in options), "linked function size")
                raw_child = self.text_at(dest, ref["size"])
                masked = refs.raw_equal.closure.masked(raw_child, [(a, 4) for a in ref["fields"]])
                require(digest(masked) == ref["sha256"], "actual linked child differs")
                line["function"] = [dest, ref["size"], digest(raw_child), digest(masked)]
                if f["to"] == "0x2a0d810":
                    line["pin_body"] = masked.hex()
            if "undefined" in ref:
                require(ref["undefined"] == sym.name, "undefined name")
            fields.append(line)
        info.update(start=start, node_window=record["start"], size=size, linked_sha256=digest(raw), fields=fields)
        check_link(record, info, body, raw)
        return info, body, raw


def examine(path, name, wanted, target, library):
    """Run the old field classifier verbatim, discarding its target-derived body."""
    folder = path / "objects"
    rows = refs.windows(folder, target, sorted(wanted), library)
    objects = load_objects(folder)
    exe = Executable(path / "index_root")
    out = []
    ordinals = defaultdict(int)
    for row in sorted(rows, key=lambda r: (int(r["start"], 16), r["symbol"])):
        row.pop("body")
        row["harness"] = HERE.name+"/"+name
        for f in row["fields"]:
            c = f["compiled"]
            if "location" in c:
                place = re.sub(r".*/registry/src/[^/]+/", "registry/", c["location"][0])
                c["location"][0] = re.sub(r".*/vendor/", "./vendor/", place)
        verify.check(target, row)
        print(f"  {row['start']} {row['bytes']} B {score(row)}/{len(row['fields'])}", end="")
        key = row["symbol"], row["sha256"]
        info, body, raw = exe.read(row, objects, ordinals[key])
        ordinals[key] += 1
        print("  linked", hex(info["start"]))
        out.append((row, info, body, raw))
    return exe.digest, out


def main():
    where = Path(sys.argv[1])
    where.mkdir()

    def write_json(name, item):
        (where / name).write_text(json.dumps(item, separators=(",", ":"))+"\n")

    old, target = history(), refs.Target()
    require(digest(target.elf.data) == SHA, "wrong target")
    wanted = {int(r["start"], 16) for r in old}
    changed = {int(f["to"], 16) for r in old for f in r["fields"] if f["class"] not in SAME}
    library = refs.placer.library()
    links, objects, linked = {}, bytearray(), bytearray()
    records, children, inputs_all = [], [], []
    for spec in sys.argv[2:]:
        name, dirname = spec.split("=", 1)
        print("Comparing", name, flush=True)
        sha, rows = examine(Path(dirname), name, wanted | changed, target, library)
        package = {"sha256": sha, "matches": []}
        links[name] = package
        for row, info, body, raw in rows:
            info["offset"] = len(objects)
            package["matches"].append(info)
            objects.extend(body)
            linked.extend(raw)
            if int(row["start"], 16) in wanted:
                records.append(row)
                inputs_all.append((row, body))
            else:
                children.append(row)
    write_json("links.json", links)
    (where / "object.bin").write_bytes(objects)
    (where / "linked.bin").write_bytes(linked)
    write_json("all-rows.json", records)
    write_json("children.json", children)
    for r in records:
        for f in r["fields"]:
            if f["class"] not in SAME:
                print("negative", r["harness"], r["start"], hex(f["offset"]), f["to"], f["compiled"].get("size"))
    best = refs.best(records)
    print("Candidate", verify.summary(best))
    write_json("records.json", best)
    from blind import predict, stripped
    starts = {(r["harness"], r["start"]) for r in best}
    inputs = {int(row["start"], 16): body for row, body in inputs_all if (row["harness"], row["start"]) in starts}
    predictions, placed = predict(target, stripped(best), inputs)
    write_json("predictions.json", predictions)
    (where / "placed.bin").write_bytes(placed)
    print("Zeroed roots", len(inputs), "predicted", len(placed), "bytes", digest(placed))


if __name__ == "__main__":
    main()
