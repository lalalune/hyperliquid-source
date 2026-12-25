#!/usr/bin/env python3
"""Extract the seven Rust ET_REL functions. This step has no ELF target input."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile


def require(ok, why):
    if not ok:
        raise ValueError(why)


def one(values, label):
    values = list(values)
    require(len(values) == 1, (label, len(values)))
    return values[0]


# Names in each existing build's output. Two functions share the account rlib.
PROBES = {
    "seq": ("account-visitor/body", "DbAccountInfo.*9visit_seq"),
    "field": ("account-visitor/body", "DbAccountInfo.*11visit_bytes"),
    "code_line": ("journal-frames/contract", "5frame5frame"),
    "slot_line": ("journal-frames/slot", "5frame5frame"),
    "account_line": ("account-journal/direct", "5frame5frame"),
    "encode": ("contract-encoder/explicit", "StoredCode.*9serialize"),
    "decode": ("contract-decoder/body", "StoredCode.*11deserialize"),
}


def canonical(name):
    # Resolve the complete ThinLTO name first. Only the promoted-CGU suffix
    # in the exported report is path-dependent. Keep the Rust instance hash.
    return re.sub(r"\.llvm\.[0-9]+$", ".llvm", name)


def u32(data, n):
    return struct.unpack_from("<I", data, n)[0]


def record(data, n):
    return data[n:n + u32(data, n) + 4]


class Object:
    def __init__(self, path):
        self.filename = path.name
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", path)
        self.sections = list(elf.iter_sections())
        self.syms = list(elf.get_section_by_name(".symtab").iter_symbols())
        self.rela = {}
        for sec in self.sections:
            if sec["sh_type"] == "SHT_RELA":
                self.rela[sec["sh_info"]] = [
                    (r["r_offset"], r["r_info_type"], r["r_addend"], self.syms[r["r_info_sym"]])
                    for r in sec.iter_relocations()
                ]

    def name(self, sym):
        return sym.name or self.sections[sym["st_shndx"]].name

    def contents(self, sym, size=None):
        section = self.sections[sym["st_shndx"]]
        start = sym["st_value"]
        n = sym["st_size"] or size or section.data_size
        data = section.data()[start:start+n]
        require(len(data) == n, "short compiler section")
        return data

    def unwind(self, sym):
        sec = one((i for i, s in enumerate(self.sections) if s.name == ".eh_frame"), "frame")
        refs = self.rela[sec]
        data = self.sections[sec].data()
        pc, kind, addend, _ = one((r for r in refs if r[3]["st_shndx"] == sym["st_shndx"]), "FDE")
        pos = pc - 8
        fde = record(data, pos)
        base = pos + 4 - u32(fde, 4)
        cie = record(data, base)
        require(kind == 2 and addend == 0 and u32(fde, 8) == 0, "initial PC relocation")
        require(u32(fde, 12) == sym["st_size"], "unwind range")
        lsda = b""
        if fde[16]:
            require(fde[16] == 4 and u32(fde, 17) == 0, "LSDA reference")
            _, kind, addend, table = one((r for r in refs if r[0] == pos+17), "LSDA")
            require(kind == 2 and addend == 0, "LSDA relocation")
            require(self.name(table) == ".gcc_except_table." + sym.name, "LSDA owner")
            lsda = self.contents(table)
            _, kind, addend, pers = one((r for r in refs if r[0] == base+19), "personality")
            require((kind, addend, self.name(pers)) == (2, 0, "DW.ref.rust_eh_personality"), "CIE")
        return {"cie": cie.hex(), "fde": fde.hex(), "lsda": lsda.hex()}


class Probe:
    def __init__(self, folder):
        self.objs = [Object(p) for p in sorted(folder.glob("*.o"))]

    def lookup(self, obj, sym):
        if isinstance(sym["st_shndx"], int):
            return obj, sym
        return one(((o, s) for o in self.objs for s in o.syms
                    if s.name == sym.name and isinstance(s["st_shndx"], int)
                    and s["st_info"]["bind"] != "STB_LOCAL"), sym.name)

    def template(self, obj, sym):
        obj, s = self.lookup(obj, sym)
        i = s["st_shndx"]
        raw = obj.sections[i].data()
        require(obj.sections[i].name.startswith(".text.") and s["st_value"] == 0, "function")
        require(s["st_size"] in (0, len(raw)), "standalone text section")
        mask = []
        for offset, kind, add, _ in obj.rela.get(i, []):
            require(kind in (2, 4, 9) and add == -4 and not u32(raw, offset), "callee RELA")
            mask.append(offset)
        return {"raw": raw.hex(), "mask": mask}

    def data(self, obj, sym, owner):
        obj, s = self.lookup(obj, sym)
        ix = s["st_shndx"]
        if s["st_info"]["type"] == "STT_FUNC":
            return {"callback_size": s["st_size"]}
        raw = obj.contents(s, 16 if s.name.startswith(".LCPI") else None)
        fields = obj.rela.get(ix, [])
        if not fields:
            return {"raw": raw.hex()}
        if fields[0][1] == 2:
            adds = []
            for off, kind, addend, entry in fields:
                require((off, kind) == (4*len(adds), 2) and obj.name(entry) == ".text."+owner,
                        "jump table relocation")
                adds.append(addend)
            require(raw == bytes(4*len(adds)), "jump table extent")
            return {"jump_addends": adds}
        if len(raw) == 24 and len(fields) == 1:
            off, kind, add, ref = fields[0]
            require((off, kind, add) == (0, 1, 0) and raw[:8] == bytes(8), "Location")
            file_obj, filename = self.lookup(obj, ref)
            n, line, column = struct.unpack_from("<QII", raw, 8)
            path = file_obj.contents(filename)[:n].decode()
            package = one((p for p in ("serde_core", "bytes", "ruint") if "/"+p+"-" in path), "package")
            return {"suffix": package + "/src/" + path.split("/src/")[-1],
                    "line": line, "column": column}
        methods = []
        for off, kind, add, ref in fields:
            require((kind, add) == (1, 0) and raw[off:off+8] == bytes(8), "table ABS64")
            methods.append({"offset": off, "name": canonical(obj.name(ref)),
                            **self.template(obj, ref)})
        return {"raw": raw.hex(), "methods": methods}

    def capture(self, pattern):
        o, s = one(((o, s) for o in self.objs for s in o.syms if
                    isinstance(s["st_shndx"], int) and s["st_info"]["type"] == "STT_FUNC"
                    and re.search(pattern, s.name)), pattern)
        i = s["st_shndx"]
        raw = o.contents(s)
        require(s["st_value"] == 0 and o.sections[i].name == ".text."+s.name and
                len(raw) == o.sections[i].data_size, "function section")
        fields = []
        for off, kind, add, ref in o.rela[i]:
            require(kind in (2, 4, 9) and add == -4 and not u32(raw, off), "RELA")
            name = canonical(o.name(ref))
            row = {"offset": off, "type": kind, "symbol": name, "addend": add}
            if kind == 2:
                row["object"] = self.data(o, ref, s.name)
            if kind == 4 and any(k in name for k in ("do_reserve_and_handle", "BytecodeInner", "6custom")):
                row["helper"] = self.template(o, ref)
                if "do_reserve_and_handle" in name:
                    file = self.lookup(o, ref)[0].filename
                    row["instance"] = one((k for k in ("lf", "frame") if file.startswith("libframe."+k+".")), file)
            fields.append(row)
        return {"function": s.name, "sha256": sha256(raw).hexdigest(),
                "relocations": fields, **o.unwind(s)}


def extract(root, prefix):
    probes, records = {}, {}
    for label, (folder, pattern) in PROBES.items():
        if folder not in probes:
            probes[folder] = Probe(root / (prefix + folder))
        records[label] = probes[folder].capture(pattern)
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--prefix", default="")
    args = parser.parse_args()
    print(json.dumps(extract(args.root, args.prefix), indent=2, sort_keys=True))
