"""Extract six independent post-ThinLTO Rust sections and check private-input assumptions."""
from io import BytesIO
import argparse
from elftools.elf.elffile import ELFFile
from sealed import HERE, Path, STARTS, compare, compiler, json, only, require, sha, struct, witness

KEY = ["handle", "malloc", "memcpy", "malloc", "concat", "free", "free"]
SUFFIX = ["handle", "handle", "pair", "resume", "resume", "free", "resume"]
DEC = ["read", "alphabet", "base64", "error_fmt", "string_fmt", "format", "format_inner",
       "free", "switch", "io", "free", "free", "error", "resume", "panic"]
SYMBOLS = {"handle": "12handle_error", "malloc": "_rjem_malloc", "memcpy": "memcpy",
           "concat": "6concat", "free": "_rjem_sdallocx", "pair": "3ptr67drop_in_place",
           "resume": "_Unwind_Resume", "base64": "13encode_engine", "error_fmt": "decode..Error",
           "string_fmt": "StringNt", "format_inner": "format_inner", "panic": "panic_in_cleanup",
           "io": "std..io..error..Error", "error": "drop_in_place$LT$rmp_serde..decode..Error"}
LOCAL = ("alphabet", "string_fmt", "switch", "io", "error")


def layout(buf):
    """Check terminal-only excess padding on the compiler input."""
    pos, rows = 0, []
    while pos < len(buf):
        n, back = struct.unpack_from("<II", buf, pos)
        end = pos+4+n
        require(n and end <= len(buf) and end % 4 == 0, "CFI extent")
        if back:
            tail = buf[pos+16:end]
            pad = len(tail) - witness.unwind.program_end(tail)
            require(0 <= pad <= 7 and (pad < 4 or end == len(buf)), "interior extra alignment")
            rows.append(pad)
        pos = end
    return rows


def rels(unit, sec):
    return [dict(offset=o, width=4, kind=k, addend=ad, symbol=unit.symbol(i), index=i)
            for o, (k, i, ad) in sorted(unit.relocations(sec).items())]


class Unit:
    def __init__(self, raw):
        self.sha = sha(raw)
        elf = ELFFile(BytesIO(raw))
        obj = self.obj = witness.unwind.Object(raw)
        require(elf["e_type"] == "ET_REL", "compiler object")
        syms = elf.get_section_by_name(".symtab")
        self.pads = layout(elf.get_section_by_name(".eh_frame").data())
        self.rows, self.local, self.operands, self.switches = {}, {}, {}, {}
        old = compiler()
        for a, prev in zip(STARTS, old):
            key = "3key17" if a in STARTS[:3] else "6decode17"
            names, sec, at, n = only((names, s, pos, size) for names, s, pos, size in obj.functions()
                                     if size == prev["size"] and any("evm_db_table_helpers" in name and
                                                                     key in name for name in names))
            body = obj.section(sec)
            require(not at and len(body) == n and compare(body, prev["body"], prev["relocations"])
                    ["relocation_qualified"], "historic Rust section")
            roles = KEY + ([] if a == STARTS[0] else ["malloc"]) + SUFFIX if key == "3key17" else DEC
            fields = rels(obj, sec)
            require(len(fields) == len(roles) == len(prev["relocations"]), "field count")
            for f, role, orig in zip(fields, roles, prev["relocations"]):
                off, idx = f["offset"], f["index"]
                require((off, f["kind"]) == (orig["offset"], orig["kind"]) and f["addend"] == -4
                        and body[off:off+4] == bytes(4), "RELA geometry")
                sym = syms.get_symbol(idx)
                target = sym["st_shndx"]
                label = f["symbol"]
                if role in SYMBOLS:
                    require(SYMBOLS[role] in label, "compiler role " + role)
                if role == "read":
                    require(("deserialize" if a == STARTS[-1] else "9any_inner") in label, "reader")
                if role in LOCAL:
                    require(sym["st_info"]["type"] == "STT_SECTION" and sym["st_info"]["bind"] == "STB_LOCAL"
                            and not sym["st_value"] and not (elf.get_section(target)["sh_flags"] & 0x200),
                            "non-COMDAT private definition")
                    if role == "switch":
                        links = sorted(obj.relocations(target).items())
                        entries = [add-o for o, (k, i, add) in links]
                        require(len(links) == 7 and all(k == 2 and obj.syms[i][2] == sec and j*4 == o
                                                        for j, (o, (k, i, add)) in enumerate(links))
                                and obj.section(target) == bytes(28) and
                                entries == prev["operands"][str(off)]["entries"], "compiler switch")
                        self.switches[a] = (target, entries)
                    else:
                        require(self.local.setdefault(role, target) == target, "shared section")
                if role == "format":
                    require(obj.section_name(target) == ".rodata.str1.1" and sym["st_size"] == 6
                            and elf.get_section(target)["sh_flags"] & 0x30 == 0x30, "mergeable format")
                if role in ("format", "alphabet"):
                    value = bytes.fromhex(prev["operands"][str(off)]["hex"])
                    pos = sym["st_value"]
                    require(value == obj.section(target)[pos:pos+len(value)], "compiler constant")
                    if role == "alphabet":
                        require(obj.section(target) == value and len(value) == 323 and
                                elf.get_section(target)["sh_flags"] == 2, "unmerged alphabet")
                self.operands[a, role] = prev["operands"][str(off)]
                f["role"] = role
            self.rows[a] = (sec, body, fields)
        require(all(s < self.local["alphabet"] for s, _ in self.switches.values()), "switch before engine")
        error = rels(obj, self.local["error"])
        self.nested = only(f["offset"] for f in error if obj.syms[f["index"]][2] == self.local["io"])
        require(self.nested == 30, "nested drop")

    def shape(self, role):
        items = [o.get("to", o) for (_, r), o in self.operands.items() if r == role]
        require(items and all(o == items[0] for o in items), "shared " + role)
        return items[0]


def linked(folder):
    path = only(folder.glob("*.o"))
    unit = Unit(path.read_bytes())
    elf = ELFFile(BytesIO((folder / "linked").read_bytes()))
    lines = (folder / "link.map").read_text().splitlines()
    text = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")

    def data(sec, addr, n):
        pos = addr - sec["sh_addr"]
        require(0 <= pos <= sec["sh_size"]-n, "linked read")
        return sec.data()[pos:pos+n]

    def address(sec):
        suffix = path.name + ":(" + unit.obj.section_name(sec) + ")"
        return only(int(s.split()[0], 16) for s in lines if s.endswith(suffix))

    private = {r: address(s) for r, s in unit.local.items()}
    fields = 0
    for a, (sec, body, rows) in unit.rows.items():
        va = address(sec)
        image = data(text, va, len(body))
        require(compare(body, image, rows)["relocation_qualified"], "linked body")
        for row in rows:
            off, role = row["offset"], row["role"]
            dest = va + off + 4 + struct.unpack_from("<i", image, off)[0]
            if role in private:
                require(private[role] == dest, "private linked reference")
                fields += 1
            if role == "switch":
                sw, entries = unit.switches[a]
                require(dest == address(sw) and dest + 28 <= private["alphabet"] and
                        [dest + x - va for x in struct.unpack("<7i", data(ro, dest, 28))] == entries,
                        "linked switch and engine order")
                fields += 1
    require(fields == 15 and data(ro, private["alphabet"], 323) == unit.obj.section(unit.local["alphabet"]),
            "linked private fields")
    return dict(unit_sha256=unit.sha, cfi_padding=unit.pads, private_fields=fields,
                helper_sections=unit.local, switch_sections=[s for s, _ in unit.switches.values()],
                switch_to_alphabet=[private["alphabet"]-address(s) for s, _ in unit.switches.values()])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    summary = {}
    for k in ("base", "8", "24"):
        summary[k] = linked(args.workspace / k)
        print(k, summary[k]["unit_sha256"], "switch to engine", summary[k]["switch_to_alphabet"])
    require((HERE / "unit.bin").read_bytes() == only((args.workspace / "base").glob("*.o")).read_bytes(),
            "retained build")
    out = (json.dumps(summary, indent=2) + "\n").encode()
    if args.export:
        args.export.write_bytes(out)
    else:
        require((HERE / "builds.json").read_bytes() == out, "build replay")
    print("all six compiler bodies and 89 fields checked in each of three links", sha(out))
