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
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557",
}
PROFILE = {"tls": (), "io": ("io",), "ssl": ("ssl",), "all": ("io", "ssl")}
SITE = 0x2c954f0
TABLES = {0x644e7f8: SITE, 0x63f9240: 0x14c4a90, 0x640e648: 0x1740d70}


def digest(data):
    return sha256(data).hexdigest()


def require(test, reason):
    if not test:
        raise ValueError(reason)


def objects(target, family, count, level):
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    with TemporaryDirectory() as out:
        cmd = ["rustc", "+1.95.0", "--cfg", "tls", "--crate-name", "error_probe", "--edition", "2021",
               "--target", "x86_64-unknown-linux-gnu", "-C", "overflow-checks=yes", "-C", "lto=thin",
               "--emit=obj", "-C", f"codegen-units={count}", "-C", f"opt-level={level}"]
        for option in PROFILE[family]:
            cmd.extend(["--cfg", option])
        cmd.extend(["-C", "save-temps", "--out-dir", out, "-L", f"dependency={deps}",
                    "-L", f"dependency={target}/release/deps"])
        for crate, version, variant in [("native_tls", "0.2.14", "e695079d0408ad06"),
                                        ("openssl", "0.10.73", "04cbb309cc63f769"),
                                        ("tikv_jemallocator", "0.6.0", "25c9d07a6f09e7d1")]:
            info = (deps / f"{crate}-{variant}.d").read_bytes()
            require(f"{crate.replace('_','-')}-{version}/src/lib.rs".encode() in info, "locked release")
            cmd.extend(["--extern", f"{crate}={deps}/lib{crate}-{variant}.rlib"])
        subprocess.run(cmd+["probe.rs"], cwd=PACKET, check=True)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.rcgu.o"))}


def profiles(target):
    result = []
    selected = {}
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
                        if "drop_in_place" not in s.name:
                            continue
                        if "native_tls..Error" in s.name:
                            role = "tls"
                        elif "std..io..error..Error" in s.name:
                            role = "io"
                        elif "openssl..error..ErrorStack" in s.name:
                            role = "ssl"
                        else:
                            continue
                        sizes.append(f"{role}={s['st_size']}")
                manifest = "".join(digest(b)+"  "+p+"\n" for p, b in files.items())
                result.append(f"{family}\t{count}\t{level}\t{len(files)}\t{digest(manifest.encode())}\t" +
                              ",".join(sorted(sizes)))
                if family == "tls" and level == 3 and count in (2, 4):
                    selected[count] = files
    require(len(result) == 64 and selected.keys() == {2, 4}, "complete profiles")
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

    def method(name, source_unit=None):
        matches = [(key, item) for key, (_, sym, _) in units.items()
                      for item in sym.get_symbol_by_name(name) or [] if isinstance(item["st_shndx"], int)]
        (unit, s), = [pair for pair in matches if pair[0] == (source_unit or owner)] or matches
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

    def descriptor(unit, index, kind):
        elf, symbols, fields = units[unit]
        sec = elf.get_section(index)
        require(sec.data_size == 88 and sec.name.startswith(".data.rel.ro."), "compiler table")
        ptrs = {}
        for row in fields[index].iter_relocations():
            fn = symbols.get_symbol(row["r_info_sym"])
            require(row["r_info_type"] == 1 and not row["r_addend"], "descriptor slot")
            ptrs[row["r_offset"]] = fn.name or elf.get_section(fn["st_shndx"]).name.removeprefix(".text.")
        need = {0} | set(range(24, 88, 8))
        require(set(ptrs) == need and kind in ptrs[0] and "drop_in_place" in ptrs[0], "receiver")
        return ptrs, struct.unpack_from("<QQ", sec.data(), 8)

    table, = [ix for ix in refs if obj.get_section(ix).name.startswith(".data.rel.ro.")
              and obj.get_section(ix).data_size == 88 and "native_tls..Error" in label(slots(ix)[0])]
    ptrs, layout = descriptor(owner, table, "native_tls..Error")
    require(layout == (40, 8) and "native_tls..Error" in ptrs[24] and "fmt..Debug" in ptrs[24]
            and "native_tls..Error" in ptrs[32] and "fmt..Display" in ptrs[32], "TLS Error")
    display = slots(table)[40]["st_shndx"]
    pair = slots(display)
    require(obj.get_section(display).data_size == 32 and label(pair[0]) == ptrs[0] and
            label(pair[24]) == ptrs[32] and obj.get_section(display).data()[:24] ==
            obj.get_section(table).data()[:24], "compiler Display")
    methods = {k: method(ptrs[k]) for k in (0, 48, 56, 64, 72, 80)}
    nested = {}
    for role in (48, 72):
        for off, kind, width in ((54, "std..io..error..Error", 8), (62, "openssl..error..ErrorStack", 24)):
            unit, addr, _ = methods[role][2][off]
            child, size = descriptor(unit, addr, kind)
            require(size == (width, 8), "child layout")
            nested[role, off] = method(child[0], unit)
    require(nested[48, 54][1]["symbol"] == nested[72, 54][1]["symbol"] and
            methods[0][1]["relocations"][1]["symbol"].removeprefix(".text.") == nested[48, 54][1]["symbol"],
            "same named io drop")
    return methods, nested, ptrs


def analyze(args):
    prior = args.prior / PRIOR
    require(all(digest((prior / "harness/thinlto_sv1" / n).read_bytes()) == pin for n, pin in INPUTS.items()),
            "Wave 20 inputs")
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() ==
            "rustc 1.95.0 (59807616e 2026-04-14)", "compiler version")
    require(digest((PACKET / "probe.rs").read_bytes()) ==
            "c554d23deaf3c1d77651fa3acd3ca80ab883030c9737d75ad81ef170cf720568", "probe")
    files, matrix = profiles(args.target.resolve())
    print("64 compiler profiles", digest(matrix), flush=True)
    require(digest(matrix) == "22d9be32becd333b5e0ce2ec585c61df125f79e5e0885ffbb630f6cd054ecd6d",
            "compiler matrix")
    candidates = {n: decode(units) for n, units in files.items()}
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

    def error_table(base, width):
        display = rel[base+40]
        for table in (base, display):
            require(struct.unpack("<QQ", read(table+8, 16, ".data.rel.ro")) == (width, 8), "layout")
        require(rel[base] == rel[display] and rel[base+32] == rel[display+24], "Display slots")
        require(all(rel[base+k] in frames for k in (0, 24, 32, 48, 56, 64, 72, 80)), "Error slots")
        return display

    tables = []
    for p, addr in TABLES.items():
        units = 2 if addr == SITE else 4
        methods, nested, ptrs = candidates[units]
        require((rel[p], rel[p+24], rel[p+32]) == (addr, 0x475bee0, 0x475c0c0), "native-tls slots")
        display = error_table(p, 40)
        tab = dict(base=p, display=display, cgu=units, compiler_slots=ptrs, debug=rel[p+24], fmt=rel[p+32])
        observed = {k: evidence(rel[p+k], v) for k, v in methods.items()}
        for role, row in observed.items():
            require(row["comparison"] and row["comparison"]["relocation_qualified"], f"{addr:#x} slot {role}")
        tab["methods"] = observed
        other, _, _ = candidates[6-units]
        wrong = evidence(addr, other[0])
        require(wrong["comparison"] is None and {wrong["bytes"], wrong["compiler"]["bytes"]} == {412, 419},
                "alternate size")
        tab["wrong_length"] = wrong
        type_id = read(disp(rel[p+56], 6), 16, ".rodata")
        source_id = methods[56][2][6][2][:16]
        require(type_id.hex() == "1009f6d3d5b6c3415befcb2d1a327632" and type_id != source_id, "TypeId residue")
        tab.update(target_type_id=type_id.hex(), source_type_id=source_id.hex())
        require(read(disp(rel[p+64], 3), 40, ".rodata") == methods[64][2][3][2], "description")
        children = []
        for off, width in ((54, 8), (62, 24)):
            child = disp(rel[p+48], off)
            cause_child = disp(rel[p+72], off)
            require((child == cause_child) == (p != 0x640e648), "source and cause routes")
            pair = error_table(child, width)
            cause_pair = error_table(cause_child, width)
            require(rel[child+32] == rel[cause_child+32], "shared child Display")
            outcomes = {48: evidence(rel[child], nested[48, off]),
                        72: evidence(rel[cause_child], nested[72, off])}
            selected = evidence(rel[child], nested[72, off])
            require(selected["comparison"] and selected["comparison"]["relocation_qualified"],
                    "source drop specialization")
            print(hex(addr), "child", off, hex(rel[child]), [(x["bytes"], x["compiler"]["bytes"],
                  bool(x["comparison"] and x["comparison"]["relocation_qualified"])) for x in outcomes.values()])
            if off == 54:
                require(outcomes[48]["compiler"]["bytes"] == 173 and outcomes[48]["comparison"] is None and
                        outcomes[72]["bytes"] == 209 and outcomes[72]["comparison"]["relocation_qualified"],
                        "distinct io helper objects")
                io_drop = rel[child]
            else:
                require(all(x["comparison"] and x["comparison"]["relocation_qualified"]
                            for x in outcomes.values()), "OpenSSL error stack")
            children.append(dict(descriptor=child, display=pair, outcomes=outcomes,
                                 cause_descriptor=cause_child, cause_display=cause_pair, matched_source=selected))
        tab["children"] = children
        code, meta, _ = methods[0]
        refs = []
        for field in meta["relocations"]:
            off = field["offset"]
            dst = disp(addr, off)
            if field["kind"] == 9:
                require(field["symbol"] == "_rjem_sdallocx" and
                        (dst, rel[dst]) == (0x64df4a0, 0x635de30), "allocator GOT")
                refs.append(dict(offset=off, address=dst, addend=rel[dst], sha256=digest(native(rel[dst]))))
            else:
                require(field["kind"] == 4 and dst == io_drop and code[off-1] == 0xe9, "io tail jump")
                refs.append(dict(offset=off, address=dst, sha256=digest(native(dst))))
        tab["references"] = refs
        tables.append(tab)
        print(hex(addr), len(code), "raw", observed[0]["comparison"]["raw_equal_bytes"], len(refs), "fields")

    addr = SITE
    code, meta, _ = candidates[2][0][0]
    body = native(addr)
    fields = meta["relocations"]
    score = compare(code, body, fields)
    require((len(code), score["raw_equal_bytes"], score["equal_non_relocation_bytes"]) == (412, 398, 396),
            "TLS comparison")
    require([f["offset"] for f in fields] == [84, 247, 271, 398], "compiler fields")
    covered = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(compare(bad, body, fields)["relocation_qualified"] == (i in covered)
                and digest(bad) != meta["sha256"], "field mutation")
    row = dict(id=f"node115-native-tls-drop-{addr:x}", start=addr, end=frames[addr]["end"],
               fde=frames[addr]["fde"], lsda=frames[addr]["lsda"], bytes=len(code), source_offset=0,
               source_body_sha256=digest(code), target_body_sha256=digest(body), dependency="rust-core",
               receiver="native_tls::Error", role="drop_in_place", symbol=meta["symbol"], object=meta["object"],
               relocations=fields, references=tables[0]["references"], comparison=score)
    objects = {n: {k: digest(b) for k, b in items.items()} for n, items in files.items()}
    report = dict(target_sha256=TARGET, bodies_sha256=digest(code), records=[row], tables=tables, objects=objects)
    print("412 byte controls, 2 alternate profiles, 3 tables, 1 new FDE")
    return {"bodies.bin": code, "records.json": (json.dumps(report, indent=2)+"\n").encode(),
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

