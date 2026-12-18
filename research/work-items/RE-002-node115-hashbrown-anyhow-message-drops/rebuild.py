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
HSE = "RE-002-i3929-harness-same-extent-wave2"
ID = "node115-i3929-hse2-2a01ee0"
MESSAGE = {
    "String": (0x6444bb8, 0x6444548, 0x6444980, 24, "2e6aeecefc4513bb1dec1078a58555b5"),
    "&str": (0x6494fd8, 0x6494e18, 0x6494f80, 16, "6d5dcbd62c50eb637841a657711b8bb9"),
}
ROLES = {0: "object_drop", 8: "object_ref", 16: "object_boxed", 24: "object_downcast",
         32: "object_drop_front", 40: "no_backtrace"}
SELECT = {0x29e1900, 0x2a01a40, 0x2a01ee0, 0x4746960}
PROFILE = {"owned": ("owned",), "borrowed": ("borrowed",), "pair": ("owned", "borrowed"),
           "pair-io": ("owned", "borrowed", "io"), "pair-capture": ("owned", "borrowed", "capture")}


def digest(data):
    return sha256(data).hexdigest()


def require(test, reason):
    if not test:
        raise ValueError(reason)


def objects(target, family, count, level):
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    with TemporaryDirectory() as out:
        cmd = ["rustc", "+1.95.0", "--cfg", "msg", "--crate-name", "error_probe", "--edition", "2021",
               "--target", "x86_64-unknown-linux-gnu", "-C", "overflow-checks=yes", "-C", "lto=thin",
               "--emit=obj", "-C", f"codegen-units={count}", "-C", f"opt-level={level}"]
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
    selected = None
    for family in PROFILE:
        for count in (2, 3, 4, 5, 6, 7, 8, 16):
            for level in (2, 3):
                files = objects(target, family, count, level)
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
                manifest = "".join(digest(b)+"  "+p+"\n" for p, b in files.items())
                result.append(f"{family}\t{count}\t{level}\t{len(files)}\t{digest(manifest.encode())}\t" +
                              ",".join(sorted(sizes)))
                if (family, count, level) == ("pair", 4, 3):
                    selected = files
    require(len(result) == 80 and selected, "complete profiles")
    return selected, ("profile\tcgu\topt\tobjects\tmanifest_sha256\tsizes\n"+"\n".join(result)+"\n").encode()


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
    files, matrix = profiles(args.target.resolve())
    require(digest(matrix) == "8a7850e221b102bd4ef981ede9bdc8377eac9a5e0b1f0f5f0eadaa609e1d6eb5", "profiles")
    compiled, method, location = decode(files)
    print("80 unrevised compiler profiles", digest(matrix))
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    elf = ELFFile(BytesIO(image))
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    rel = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    jumps = {r["r_offset"]: elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
             for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_info_type"] == 7}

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
        elif kind == 4 and symbol == "_Unwind_Resume":
            plt = read(dst, 6, ".plt")
            require(plt[:2] == b"\xff\x25", "PLT")
            slot = dst+6+struct.unpack_from("<i", plt, 2)[0]
            require(jumps[slot] == symbol, "unwind import")
            proof.update(plt_slot=slot)
        else:
            require(kind == 4 and "alloc..vec..Vec" in symbol and "4drop" in symbol, "vector helper")
            helper = method(symbol)
            result = evidence(dst, helper)
            require(result["bytes"] == 246 and result["comparison"]["relocation_qualified"], "whole vector helper")
            ref, = helper[1]["relocations"]
            require(ref["symbol"] == "_rjem_sdallocx" and ref["kind"] == 9, "helper allocator")
            proof.update(helper=result, allocator=inspect_reference(dst, helper, ref))
        return proof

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
            require(row["comparison"] and row["comparison"]["relocation_qualified"], role+" "+hex(addr))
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

    # Preserve the actual failed HSE2 candidate. Same fields and extent but two
    # erroneous allocation sizes on the success and unwind paths.
    packet = args.prior / HSE
    old = (packet / "bodies.bin").read_bytes()
    data = (packet / "census.json").read_bytes()
    require(digest(old) == "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0" and
            digest(data) == "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2", "HSE2")
    previous = json.loads(data)["records"][343]
    v = 0x2a01ee0
    offset = previous["source_offset"]
    prior_code = old[offset:offset+previous["source_body_len"]]
    require(previous["id"] == ID and previous["start"] == v and previous["end"] == frames[v]["end"] and
            digest(prior_code) == previous["source_body_sha256"] and
            digest(native(v)) == previous["target_body_sha256"], "HSE2 prior")
    baseline = compare(prior_code, native(v), previous["relocations"])
    require(not baseline["relocation_qualified"] and baseline["non_relocation_difference_offsets"] == [65, 118]
            and baseline["raw_equal_bytes"] == previous["raw_equal_bytes"] == 107, "preserved rejection")
    require(compiled["&str"]["object_drop_front"][0] == compiled["&str"]["object_drop"][0] == prior_code,
            "borrowed alias")
    owned = compiled["String"]["object_drop_front"][0]
    require([(i, a, b) for i, (a, b) in enumerate(zip(prior_code, owned)) if a != b] ==
            [(65, 72, 80), (118, 72, 80)], "allocation sizes")
    print("HSE2 prior", ID, digest(prior_code), "107/141 rejected offsets 65,118")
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
        ident = ID if addr == v else f"node115-anyhow-message-drops-{addr:x}"
        row = dict(id=ident, start=addr, end=frames[addr]["end"], fde=frames[addr]["fde"],
                   lsda=frames[addr]["lsda"], bytes=len(code), source_offset=len(bodies),
                   source_body_sha256=digest(code), target_body_sha256=digest(body),
                   dependency="rust-core" if role == "drop_in_place" else "vendored-crates",
                   receiver=label, role=role, symbol=meta["symbol"], object=meta["object"],
                   relocations=fields, references=deps, comparison=result["comparison"])
        records.append(row)
        bodies.extend(code)
        print(hex(addr), role, label, len(code), len(fields), result["comparison"]["raw_equal_bytes"])
    totals = (len(bodies), sum(len(w["relocations"]) for w in records),
              sum(w["comparison"]["raw_equal_bytes"] for w in records),
              sum(w["comparison"]["equal_non_relocation_bytes"] for w in records))
    print("body bytes, fields, direct, outside", totals, "byte mutations", checks)
    require(totals == (575, 31, 453, 451), "scope")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records, tables=tables,
                  objects={n: digest(b) for n, b in files.items()}, previous=previous, baseline=baseline)
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode(),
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

