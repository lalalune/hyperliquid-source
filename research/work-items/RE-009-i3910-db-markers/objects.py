"""Read rustc 1.95 post-ThinLTO ET_REL sections before opening the capture."""

import json
import re
import struct
from contextlib import ExitStack
from pathlib import Path

from elftools.elf.elffile import ELFFile


def require(ok, what):
    if not ok:
        raise ValueError(what)


def one(values):
    value, = values
    return value


def i32(data, off):
    return struct.unpack_from("<i", data, off)[0]


def frame(data, offset):
    end = offset + 4 + i32(data, offset)
    require(0 <= offset < end <= len(data), "bad .eh_frame record")
    return data[offset:end]


def label(elf, symbol):
    return symbol.name or elf.get_section(symbol["st_shndx"]).name


def refs(elf, section):
    rows = elf.get_section_by_name(".rela" + section.name)
    if rows:
        syms = elf.get_section(rows["sh_link"])
        for r in rows.iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            yield r["r_offset"], r["r_info_type"], r["r_addend"], s


def unwind(elf, text):
    eh = elf.get_section_by_name(".eh_frame")
    data = eh.data()
    rel = {o: (k, a, label(elf, s)) for o, k, a, s in refs(elf, eh)}
    f = one(o for o, t in rel.items() if t == (2, 0, text.name)) - 8
    c = f + 4 - i32(data, f + 4)
    lsda = b""
    if data[f + 16]:
        table = elf.get_section_by_name(".gcc_except_table" + text.name[5:])
        require(data[f + 16] == 4 and rel[f + 17] == (2, 0, table.name)
                and rel[c + 19] == (2, 0, "DW.ref.rust_eh_personality")
                and not list(refs(elf, table)), "exception relocations")
        lsda = table.data()
    return dict(fde=frame(data, f).hex(), cie=frame(data, c).hex(), lsda=lsda.hex())


class Objects:
    """Resolve private section symbols locally and undefined data across CGUs."""

    def __init__(self, stack, folder):
        self.funcs, self.defined = {}, {}
        paths = sorted(p for p in sorted(folder.glob("*.rcgu.o")) if any(token in p.name for token in
                       (".libbase_crate.", ".libcheckpoint.", ".core-", "readers.readers.")))
        for path in paths:
            elf = ELFFile(stack.enter_context(path.open("rb")))
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object ABI")
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if not sym.name or not isinstance(sym["st_shndx"], int):
                    continue
                if sym["st_info"]["bind"] != "STB_LOCAL":
                    self.defined[sym.name] = elf, sym
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    sec = elf.get_section(sym["st_shndx"])
                    self.funcs[sym.name] = (elf, sec, sym["st_size"])

    def lookup(self, name):
        return one(k for k in self.funcs if k == name or self.funcs[k][1].name == name)

    def pick(self, token, n):
        return one(k for k, (_, _, size) in self.funcs.items() if token in k and size == n)

    def read(self, name, full=True):
        elf, sec, size = self.funcs[self.lookup(name)]
        require(size == len(sec.data()) and sec.name.startswith(".text."), "ELF symbol bounds")
        fields, data = [], {}
        for off, kind, add, target in refs(elf, sec):
            name = label(elf, target)
            fields.append([off, kind, add, name])
            src, s = self.defined.get(name, (elf, target)) if target["st_shndx"] == "SHN_UNDEF" else (elf, target)
            if not isinstance(s["st_shndx"], int):
                continue
            obj = src.get_section(s["st_shndx"])
            if not obj.name.startswith((".rodata", ".data")):
                continue
            start, count = s["st_value"], s["st_size"] or obj["sh_size"]
            raw = obj.data()[start:start + count]
            require(len(raw) == count, "object data extent")
            nested = [[o - start, k, a, label(src, sym)] for o, k, a, sym in refs(src, obj)
                      if start <= o < start + count]
            data[hex(off)] = dict(hex=raw.hex(), refs=nested)
        result = dict(symbol=sec.name, body=sec.data().hex(), fields=fields)
        if data:
            result["data"] = data
        if full:
            result.update(unwind(elf, sec))
        return result


def field(obj, at):
    return one(r for r in obj["fields"] if r[0] == at)


def extract(folder):
    with ExitStack() as stack:
        db, reader, old = [Objects(stack, folder / d) for d in ("db", "readers", "earlier")]
        result = {}
        for key, token, n in [
            ("hub", "db_hub_checkpoint_shard", 841),
            ("marker", "write_checkpoint_complete_marker", 128),
            ("create", "rocksdb_create_checkpoint", 264),
            ("ip", "Display$GT$3fmt", 61),
            ("shard", "RocksDbShard", 78),
            ("ip_value", "ValidatorIp", 58),
        ]:
            result[key] = db.read(db.pick(token, n), key != "ip_value")
        for owner, key in [(reader, "reader"), (old, "earlier")]:
            result[key] = owner.read(owner.pick("ReaderError", 297), key == "reader")
        for key, adapter in [("rmp", "show_rmp"), ("string", "show_db")]:
            call = reader.read(reader.pick(adapter, 51), False)
            result["show_" + key] = call
            result[key] = reader.read(field(call, 19)[3], key == "rmp")
        result["outer"] = reader.read(reader.pick("rmp_serde..encode..Error", 796), False)
        for key, owner, parent, off in [
            ("ip_callback", db, "ip", 22), ("str", db, "hub", 284),
            ("from_rocks", db, "create", 186), ("rmp_io", reader, "rmp", 150),
            ("string_debug", reader, "string", 150), ("slice_debug", reader, "outer", 355),
            ("u64", reader, "reader", 42), ("string_display", reader, "reader", 96),
            ("join", reader, "reader", 150), ("rocks_display", reader, "reader", 204),
            ("old_join", old, "earlier", 150),
        ]:
            result[key] = owner.read(field(result[parent], off)[3], False)
        result["drop_error"] = db.read(result["hub"]["data"]["0x243"]["refs"][0][3], False)
        result["construct"] = db.read(field(result["from_rocks"], 57)[3], False)
        for parent, off, child in [
            ("hub", 355, "create"), ("hub", 306, "shard"), ("ip_value", 19, "ip_callback"),
            ("outer", 153, "rmp"), ("outer", 720, "rmp"), ("reader", 258, "u64"),
            ("rmp", 252, "rmp_io"), ("string", 252, "string_debug"),
        ]:
            name = field(result[parent], off)[3]
            require(result[child]["symbol"] in (name, ".text." + name), "edge " + parent + "/" + child)
        return result


def canonical(obj):
    # Crate hashes and LLVM uniquifiers can depend on the build path.
    raw = re.sub(r"17h[0-9a-f]{16}E", "17hE", json.dumps(obj, sort_keys=True))
    raw = re.sub(r"\.llvm\.[0-9]+", ".llvm", raw)
    return re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", raw)


if __name__ == "__main__":
    import sys
    print(json.dumps(extract(Path(sys.argv[1])), indent=2, sort_keys=True))
