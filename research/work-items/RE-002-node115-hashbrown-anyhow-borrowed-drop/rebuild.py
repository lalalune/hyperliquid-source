"""Compare complete compiler outputs to node #115 with separate raw and relocation-qualified results."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "RE-002-node115-thinlto-std-vendor-census/sv1/"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557",
}
MESSAGE = {
    "String": (0x6444bb8, 0x6444548, 0x6444980, 24, "2e6aeecefc4513bb1dec1078a58555b5"),
    "&str": (0x6444be8, 0x6444458, 0x64449f8, 16, "6d5dcbd62c50eb637841a657711b8bb9"),
}
ROLES = {0: "object_drop", 8: "object_ref", 16: "object_boxed", 24: "object_downcast",
         32: "object_drop_front", 40: "no_backtrace"}
SELECT = {0x29f4e40}
PROFILE = {"pair": ("borrowed", "owned"), "pair-io": ("borrowed", "owned", "io"),
           "pair-bt": ("borrowed", "owned", "capture")}
MODES = {"abort-table": ("panic=abort", "force-unwind-tables=yes"),
         "unwind-table": ("panic=unwind", "force-unwind-tables=yes"), "release": (),
         "opt1": ("opt-level=1",), "unchecked": ("overflow-checks=no",)}


def digest(data):
    return sha256(data).hexdigest()


def require(test, reason):
    if not test:
        raise ValueError(reason)


def objects(target, family, count, mode):
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    with TemporaryDirectory() as out:
        cmd = ["rustc", "+1.95.0", "--cfg", "msg", "--crate-name", "error_probe", "--edition", "2021",
               "--target", "x86_64-unknown-linux-gnu", "-C", "overflow-checks=yes", "-C", "lto=thin",
               "--emit=obj", "-C", f"codegen-units={count}", "-C", "opt-level=3"]
        for option in MODES[mode]:
            cmd.extend(["-C", option])
        for option in PROFILE[family]:
            cmd.extend(["--cfg", option])
        cmd.extend(["-C", "save-temps", "--out-dir", out, "-L", f"dependency={deps}",
                    "-L", f"dependency={target}/release/deps"])
        for crate, version, variant in [("anyhow", "1.0.86", "7775a4a1ea2c7c94"),
                                        ("tikv_jemallocator", "0.6.0", "25c9d07a6f09e7d1")]:
            info = (deps / f"{crate}-{variant}.d").read_bytes()
            require(f"{crate.replace('_','-')}-{version}/src/lib.rs".encode() in info, "locked release")
            cmd.extend(["--extern", f"{crate}={deps}/lib{crate}-{variant}.rlib"])
        subprocess.run(cmd+["probe.rs"], cwd=PACKET, check=True)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.rcgu.o"))}


def profiles(target):
    result = []
    selected = {}
    others = []
    for family in PROFILE:
        for count in (2, 3, 4, 8):
            for mode in MODES:
                files = objects(target, family, count, mode)
                sizes = []
                for name, content in files.items():
                    obj = ELFFile(BytesIO(content))
                    for s in obj.get_section_by_name(".symtab").iter_symbols():
                        if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int):
                            continue
                        if "drop_in_place$LT$anyhow..error..ErrorImpl$LT$anyhow..wrapper..MessageError" in s.name:
                            role = "String" if "string..String" in s.name else "&str"
                        elif "anyhow5error11object_drop" in s.name:
                            role = "object_drop"
                        elif "anyhow5error17object_drop_front" in s.name:
                            role = "object_drop_front"
                        else:
                            continue
                        sizes.append(f"{role}={s['st_size']}")
                        if role == "&str" and s["st_size"] == 101:
                            code = obj.get_section(s["st_shndx"]).data()
                            require(not s["st_value"] and len(code) == 101, "whole alternative")
                            others.append((family, count, mode, digest(code)))
                manifest = "".join(digest(b)+"  "+p+"\n" for p, b in files.items())
                result.append(f"{family}\t{count}\t{mode}\t{len(files)}\t{digest(manifest.encode())}\t" +
                              ",".join(sorted(sizes)))
                if family == "pair" and (count, mode) in ((3, "abort-table"), (4, "release")):
                    selected[mode] = files
    require(len(result) == 60 and len(selected) == 2, "complete profiles")
    require(others == [(k, 3, "abort-table", "2e304dc0f11e539bb30d7b0122132882768991ececd47ae12a733f119c47e98f")
                       for k in ("pair", "pair-bt")], "second whole-body build")
    print("two 101-byte compiler bodies", others[0][-1])
    return selected, ("profile\tcgu\tmode\tobjects\tmanifest_sha256\tsizes\n"+"\n".join(result)+"\n").encode()


def decode(files):
    units = {}
    for name, content in files.items():
        elf = ELFFile(BytesIO(content))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "compiler object")
        require(all(s["sh_type"] != "SHT_REL" for s in elf.iter_sections()), "explicit addends")
        units[name] = elf, elf.get_section_by_name(".symtab"), {
            s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    owner, = [k for k in units if k.endswith("-cgu.0.rcgu.o")]
    obj, st, refs = units[owner]

    def slots(ix):
        rel = list(refs[ix].iter_relocations())
        require(all(r["r_info_type"] == 1 and not r["r_addend"] for r in rel), "absolute pointer")
        return {r["r_offset"]: st.get_symbol(r["r_info_sym"]) for r in rel}

    def label(s):
        return s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")

    def route(s):
        r, = refs[s["st_shndx"]].iter_relocations()
        require((r["r_info_type"], r["r_addend"]) == (2, -4), "PC32")
        return st.get_symbol(r["r_info_sym"])["st_shndx"]

    def method(name):
        (unit, s), = [(key, item) for key, (_, sym, _) in units.items()
                      for item in sym.get_symbol_by_name(name) or [] if isinstance(item["st_shndx"], int)]
        elf, symbols, rel = units[unit]
        ix = s["st_shndx"]
        sec = elf.get_section(ix)
        code = sec.data()
        require(s["st_info"]["type"] == "STT_FUNC" and not s["st_value"] and
                len(code) == s["st_size"] and sec["sh_flags"] & 4, "whole function")
        fields, literals = [], {}
        if ix in rel:
            for r in rel[ix].iter_relocations():
                k = r["r_offset"]
                ref = symbols.get_symbol(r["r_info_sym"])
                parent = unit
                if ref.name.startswith("anon."):
                    (parent, ref), = [(u, z) for u, (_, t, _) in units.items()
                                      for z in t.get_symbol_by_name(ref.name) or []
                                      if isinstance(z["st_shndx"], int)]
                sym = ref.name
                addr = ref["st_shndx"]
                if isinstance(addr, int):
                    dest = units[parent][0].get_section(addr)
                    sym = sym or dest.name
                    raw = dest.data()[ref["st_value"]:]
                    literals[k] = (parent, addr, raw[:ref["st_size"] or len(raw)])
                require(r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9)
                        and code[k:k+4] == b"\0"*4, "unplaced reference")
                fields.append(dict(offset=k, width=4, kind=r["r_info_type"], addend=-4, symbol=sym))
        return code, dict(symbol=name, object=unit, bytes=len(code), sha256=digest(code),
                          relocations=fields), literals

    def literal(symbol):
        (u, s), = [(key, t) for key, (_, table, _) in units.items()
                   for t in table.get_symbol_by_name(symbol) or [] if isinstance(t["st_shndx"], int)]
        return units[u][0].get_section(s["st_shndx"]).data()[s["st_value"]:][:s["st_size"]]

    def location(unit, ix):
        _, syms, rel = units[unit]
        r, = rel[ix].iter_relocations()
        require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0), "panic file pointer")
        return literal(syms.get_symbol(r["r_info_sym"]).name)

    by_type = {}
    for ix in refs:
        section = obj.get_section(ix)
        if not section.name.startswith(".data.rel.ro.") or section.data_size != 48:
            continue
        pointers = slots(ix)
        require(pointers.keys() == ROLES.keys(), "Anyhow table shape")
        methods = {}
        for pos, role in ROLES.items():
            sym = label(pointers[pos])
            require("anyhow5error"+str(len(role))+role in sym, "helper role")
            methods[role] = method(sym)
        for pos, name in [(8, "inner"), (16, "outer")]:
            table = route(pointers[pos])
            raw = obj.get_section(table).data()
            refs2 = slots(table)
            display = refs2[40]["st_shndx"]
            pair = slots(display)
            require(len(raw) == 88 and obj.get_section(display).data()[:24] == raw[:24] and
                    obj.get_section(display).data_size == 32 and label(pair[24]) == label(refs2[32]), "Display")
            size, align = struct.unpack_from("<QQ", raw, 8)
            extra = {0} if size != 16 else set()
            require(align == 8 and set(refs2) == set(range(24, 88, 8)) | extra and set(pair) == {24} | extra,
                    "Error slots")
            if extra:
                require(label(pair[0]) == label(refs2[0]), "same drop")
            methods[name+"_type"] = method(label(refs2[56]))
            if name == "inner":
                base = size
            else:
                require(size == base+56, "outer size")
                drop = label(refs2[0])
                require("anyhow..error..ErrorImpl$LT$anyhow..wrapper..MessageError" in drop, "MessageError")
                methods["drop_in_place"] = method(drop)
        kind = "String" if "alloc..string..String" in drop else "&str"
        require(base == MESSAGE[kind][3] and kind not in by_type, "distinct receiver")
        by_type[kind] = methods
    require(by_type.keys() == MESSAGE.keys(), "complete tables")
    return by_type, method, location


def analyze(args):
    prior = args.prior / PRIOR
    require(all(digest((prior / "harness/thinlto_sv1" / n).read_bytes()) == pin for n, pin in INPUTS.items()),
            "Wave 20 inputs")
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() ==
            "rustc 1.95.0 (59807616e 2026-04-14)", "compiler version")
    require(digest((PACKET / "probe.rs").read_bytes()) ==
            "53fb0bd79c1d328f51fb2a044dbf299537477e712470cec4fa84654f6beca27a", "probe")
    groups, matrix = profiles(args.target.resolve())
    require(digest(matrix) == "df78ae6062c5185a9d9a323c7aea7bf99a67b52fb49b035939d8937a1f9ffdb5", "profiles")
    print("60 compiler profiles", digest(matrix))
    files = groups["abort-table"]
    compiled, method, location = decode(files)
    default, alternate, _ = decode(groups["release"])
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    elf = ELFFile(BytesIO(image))
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    rel = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    def read(addr, n, section=".text"):
        sec = elf.get_section_by_name(section)
        require(sec["sh_addr"] <= addr and addr+n <= sec["sh_addr"]+sec["sh_size"], section)
        off = addr+sec["sh_offset"]-sec["sh_addr"]
        return image[off:off+n]

    def native(addr):
        return read(addr, frames[addr]["end"]-addr)

    def disp(addr, k):
        return addr+k+4+struct.unpack("<i", read(addr+k, 4))[0]

    def evidence(addr, source):
        code, source_meta, _ = source
        body = native(addr)
        fields = source_meta["relocations"]
        score = compare(code, body, fields) if len(code) == len(body) else None
        return dict(start=addr, bytes=len(body), target_body_sha256=digest(body),
                    compiler=source_meta, comparison=score)

    def shape(base, width):
        display = rel[base+40]
        for p in (base, display):
            require(struct.unpack("<QQ", read(p+8, 16, ".data.rel.ro")) == (width, 8), "layout")
            require((p in rel) == (width != 16), "drop presence")
        require(rel.get(base) == rel.get(display) and rel[base+32] == rel[display+24], "Display pair")
        require(all(rel[base+k] in frames for k in range(24, 88, 8) if k != 40), "Error slots")
        return display

    def inspect_reference(addr, source, field):
        off, symbol, kind = field["offset"], field["symbol"], field["kind"]
        dst = disp(addr, off)
        proof = dict(offset=off, address=dst)
        if kind == 2:
            unit, ix, data = source[2][off]
            if len(data) == 60:
                require(read(dst, 60, ".rodata") == data == b"internal error: entered unreachable code: invalid Once state",
                        "panic message")
                proof.update(message=data.decode())
            else:
                path = location(unit, ix)
                require(len(data) == 24 and read(dst+8, 16, ".data.rel.ro") == data[8:] and
                        read(rel[dst], len(path), ".rodata") == path and path.endswith(b"/sys/sync/once/futex.rs\0"),
                        "compiler panic location")
                length, line, col = struct.unpack_from("<QII", data, 8)
                require(length+1 == len(path), "panic path length")
                proof.update(file=path[:-1].decode(), line=line, column=col)
        elif kind == 9:
            allowed = {"_rjem_sdallocx": (0x64df4a0, 0x635de30),
                       "_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt": (0x64df6b8, 0x1680e80)}
            require((dst, rel[dst]) == allowed[symbol], "GOT and relative addend")
            proof.update(addend=rel[dst], target=digest(native(rel[dst])))
        else:
            require(kind == 4 and "alloc..vec..Vec" in symbol and "4drop" in symbol, "vector helper")
            current = evidence(dst, method(symbol))
            require(current["compiler"]["bytes"] == 245 and current["comparison"] is None, "helper rejection")
            helper = alternate(symbol)
            result = evidence(dst, helper)
            require(result["bytes"] == 246 and result["comparison"]["relocation_qualified"], "release helper")
            ref, = helper[1]["relocations"]
            require(ref["symbol"] == "_rjem_sdallocx" and ref["kind"] == 9, "helper allocator")
            proof.update(abort_helper=current, release_helper=result, allocator=inspect_reference(dst, helper, ref))
            print(hex(dst), "vector helper 245/246 length rejected, release 246/246 outside fields checked")
        return proof

    def unwind(addr, src):
        unit = ELFFile(BytesIO(files[src[1]["object"]]))
        sym = unit.get_section_by_name(".symtab")
        target, = sym.get_symbol_by_name(src[1]["symbol"])
        table = unit.get_section_by_name(".eh_frame").data()
        r, = [r for r in unit.get_section_by_name(".rela.eh_frame").iter_relocations()
              if sym.get_symbol(r["r_info_sym"])["st_shndx"] == target["st_shndx"]]
        require((r["r_info_type"], r["r_addend"]) == (2, 0), "unplaced PC32 FDE")
        f = r["r_offset"] - 8
        c = f + 4 - struct.unpack_from("<I", table, f+4)[0]
        frame = frames[addr]
        require(frame["lsda"] is None, "no LSDA")
        cie = table[c:c+24]
        fde = table[f:f+36]
        native_fde = read(frame["fde"], 36, ".eh_frame")
        require(len(cie) == 24 and cie == read(frame["cie"], 24, ".eh_frame") and
                struct.unpack_from("<II", cie) == (20, 0), "whole CIE")
        require(fde[:4] == native_fde[:4] == struct.pack("<I", 32) and
                struct.unpack_from("<II", fde, 8) == (0, len(src[0])) and
                fde[12:] == native_fde[12:], "FDE length, range, CFA instructions")
        require(frame["fde"]+4-struct.unpack_from("<I", native_fde, 4)[0] == frame["cie"] and
                frame["fde"]+8+struct.unpack_from("<i", native_fde, 8)[0] == addr, "FDE pointers")
        require(all(cie[:j]+bytes([cie[j]^1])+cie[j+1:] != read(frame["cie"], 24, ".eh_frame")
                    for j in range(len(cie))), "CIE corruption")
        print(hex(addr), "24-byte CIE and 36-byte FDE agree apart from two address fields")
        return dict(compiler_cie=cie.hex(), compiler_fde=fde.hex(), native_fde=native_fde.hex(),
                    cie=frame["cie"], fde=frame["fde"])

    tables, winners = [], {}
    for label, (impl, inner, outer, size, type_id) in MESSAGE.items():
        methods = compiled[label]
        entries = {role: rel[impl+pos] for pos, role in ROLES.items()}
        entries.update(inner_type=rel[inner+56], outer_type=rel[outer+56], drop_in_place=rel[outer])
        table = dict(receiver=label, impl=impl, inner=inner, outer=outer, inner_display=shape(inner, size),
                     outer_display=shape(outer, size+56))
        observed = {}
        for role, addr in entries.items():
            src = methods[role]
            row = evidence(addr, src)
            if role in ("object_drop", "object_drop_front", "drop_in_place") and addr not in SELECT:
                require(row["comparison"] is None, "abort length control")
                print(hex(addr), role, label, len(src[0]), row["bytes"], "rejected length")
            else:
                require(row["comparison"] and row["comparison"]["relocation_qualified"], role+" "+hex(addr))
            release = evidence(addr, default[label][role])
            if addr in SELECT:
                require(release["comparison"] is None and release["compiler"]["bytes"] == 92, "release length")
                row["unwind"] = unwind(addr, src)
            else:
                require(release["comparison"]["relocation_qualified"], "release counterpart")
            row["release_profile"] = release
            if role in ("object_ref", "object_boxed", "object_downcast", "inner_type", "outer_type"):
                ref, = src[1]["relocations"]
                off = ref["offset"]
                dst = disp(addr, off)
                require(ref["kind"] == 2, "PC32 route")
                if role in ("object_ref", "object_boxed"):
                    require(dst == (inner if role == "object_ref" else outer), "message route")
                else:
                    data = src[2][off][2][:16]
                    actual = read(dst, 16, ".rodata")
                    require((actual == data) == (role == "object_downcast"), "inner value vs wrapper TypeId")
                    if role == "object_downcast":
                        require(data.hex() == type_id, "downcast type")
                    row.update(source_constant=data.hex(), target_constant=actual.hex())
                row["destination"] = dst
            observed[role] = row
            if addr in SELECT:
                require(addr not in winners and role in ("object_drop", "object_drop_front", "drop_in_place"),
                        "unique destructor")
                winners[addr] = (label, role, src, row)
        table["methods"] = observed
        tables.append(table)
    require(winners.keys() == SELECT, "all candidates")

    records, bodies = [], bytearray()
    checks = 0
    for addr, (label, role, src, result) in sorted(winners.items()):
        code, meta, _ = src
        body = native(addr)
        fields = meta["relocations"]
        covered = {k for f in fields for k in range(f["offset"], f["offset"]+4)}
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            require(compare(bad, body, fields)["relocation_qualified"] == (i in covered)
                    and digest(bad) != meta["sha256"], "field and non-field controls")
            checks += 1
        for changed in (code[:-1], code+b"\0"):
            require(len(changed) != len(body) and digest(changed) != meta["sha256"], "extent controls")
        deps = [inspect_reference(addr, src, field) for field in fields]
        ident = f"node115-anyhow-borrowed-drop-{addr:x}"
        row = dict(id=ident, start=addr, end=frames[addr]["end"], fde=frames[addr]["fde"],
                   lsda=frames[addr]["lsda"], bytes=len(code), source_offset=len(bodies),
                   source_body_sha256=digest(code), target_body_sha256=digest(body),
                   dependency="rust-core",
                   receiver=f"anyhow::ErrorImpl<MessageError<{label}>>", role=role, symbol=meta["symbol"], object=meta["object"],
                   relocations=fields, references=deps, comparison=result["comparison"])
        records.append(row)
        bodies.extend(code)
        print(hex(addr), role, label, len(code), len(fields), result["comparison"]["raw_equal_bytes"])
    totals = (len(bodies), sum(len(w["relocations"]) for w in records),
              sum(w["comparison"]["raw_equal_bytes"] for w in records),
              sum(w["comparison"]["equal_non_relocation_bytes"] for w in records))
    print("body bytes, fields, direct, outside", totals, "byte mutations", checks)
    require(totals == (101, 5, 81, 81), "scope")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records, tables=tables,
                  objects={group: {n: digest(b) for n, b in fs.items()} for group, fs in groups.items()})
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(),
            "profiles.tsv": matrix}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)

