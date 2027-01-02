"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_sv1"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
SECTIONS = {
    "trigger": (18, "4bf9014febe547fe402decc242aa89dca6f44dcbc9d96874bcc21b563cb5f113", [
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.13.rcgu.o.rcgu.o",
         "_ZN159_$LT$log4rs..append..rolling_file..policy..compound..trigger..size..SizeTrigger$u20$as$u20$log4rs..append..rolling_file..policy..compound..trigger..Trigger$GT$7trigger17h3b7a0aa125e78aa9E.llvm.9985248703781278093"),
    ]),
    "size_hint": (18, "db0ee23023709f652ca9c44267908ed58b46b98c70604cf663f48297a918ee51", [
        ("thinlto_sv1-eefa8ce319e0a58e.axum_core-33751e78ac53745a.axum_core.6835edf22bc1479b-cgu.1.rcgu.o.rcgu.o",
         "_ZN88_$LT$http_body..combinators..map_err..MapErr$LT$B$C$F$GT$$u20$as$u20$http_body..Body$GT$9size_hint17h939b1b912d7492a3E.llvm.14559772899652549223"),
    ]),
    "policy": (13, "0d76c11f5837cc82321b4a0e714de5fee9c4677add1ff1fcd03eeb7372016583", [
        ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.12.rcgu.o",
         "_ZN96_$LT$http_body..combinators..box_body..UnsyncBoxBody$LT$D$C$E$GT$$u20$as$u20$http_body..Body$GT$13is_end_stream17h17f58c53370bff86E"),
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.04.rcgu.o.rcgu.o",
         "_ZN127_$LT$log4rs..append..rolling_file..policy..compound..CompoundPolicy$u20$as$u20$log4rs..append..rolling_file..policy..Policy$GT$14is_pre_process17h560d20e1481ab59bE"),
    ]),
    "style": (16, "8695c99895b9bdfee4431d42686857bc700d682f102dd449213dee91900e4baf", [
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.03.rcgu.o.rcgu.o",
         "_ZN91_$LT$log4rs..encode..pattern..LeftAlignWriter$LT$W$GT$$u20$as$u20$log4rs..encode..Write$GT$9set_style17hc1162f55e19cfb26E"),
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.03.rcgu.o.rcgu.o",
         "_ZN91_$LT$log4rs..encode..pattern..LeftAlignWriter$LT$W$GT$$u20$as$u20$log4rs..encode..Write$GT$9set_style17hf08da12ff80864a5E"),
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.03.rcgu.o.rcgu.o",
         "_ZN81_$LT$log4rs..encode..pattern..MaxWidthWriter$u20$as$u20$log4rs..encode..Write$GT$9set_style17h71f61ea63c13b6d8E"),
    ]),
    "flush": (13, "adbc45c8913960974cf8ac5f0732eddd4b8d6c1d7737b9744b0f39ca2226ba10", [
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.03.rcgu.o.rcgu.o",
         "_ZN84_$LT$log4rs..encode..pattern..LeftAlignWriter$LT$W$GT$$u20$as$u20$std..io..Write$GT$5flush17h25e4cd3fc83be918E"),
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.03.rcgu.o.rcgu.o",
         "_ZN84_$LT$log4rs..encode..pattern..LeftAlignWriter$LT$W$GT$$u20$as$u20$std..io..Write$GT$5flush17hc9b4236838949e33E"),
        ("thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.03.rcgu.o.rcgu.o",
         "_ZN74_$LT$log4rs..encode..pattern..MaxWidthWriter$u20$as$u20$std..io..Write$GT$5flush17hb9f3eafdce83a679E"),
    ]),
    "drop": (30, "abfc35a855d2257a875793a7dea326e0a44bf222f60221d447bc390e2fdedc0e", [
        ("thinlto_sv1-eefa8ce319e0a58e.axum_core-33751e78ac53745a.axum_core.6835edf22bc1479b-cgu.1.rcgu.o.rcgu.o",
         "_ZN4core3ptr180drop_in_place$LT$http_body..combinators..map_err..MapErr$LT$http_body..full..Full$LT$bytes..bytes..Bytes$GT$$C$axum_core..error..Error..new$LT$core..convert..Infallible$GT$$GT$$GT$17h9723decc2334cf82E.llvm.14559772899652549223"),
    ]),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, n, expected, objname, name):
    path, = sorted((build/HARNESS).glob("**/deps/"+objname))
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    table = elf.get_section_by_name(".symtab")
    t, = table.get_symbol_by_name(name)
    idx = t["st_shndx"]
    section = elf.get_section(idx)
    code = section.data()
    require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL" and
            section["sh_flags"] & 4 and t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and
            len(code) == t["st_size"] == n and digest(code) == expected, "full compiler symbol")
    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                    for s in elf.iter_sections()), "unexpected relocation")
    aliases = [s.name for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and
               s["st_shndx"] == idx and s["st_size"] == n and not s["st_value"]]
    return code, dict(member=objname, symbol=name, sha256=digest(code), aliases=sorted(aliases))


def compiler_tables(build):
    choices = {name: (role, n) for role, (n, _, options) in SECTIONS.items() for _, name in options}
    tables = []
    for member in sorted({m for _, _, options in SECTIONS.values() for m, _ in options}):
        path, = sorted((build/HARNESS).glob("**/deps/"+member))
        elf = ELFFile(BytesIO(path.read_bytes()))
        symbols = elf.get_section_by_name(".symtab")
        for section in elf.iter_sections():
            if section["sh_type"] != "SHT_RELA" or not section.name.startswith(".rela.data.rel.ro."):
                continue
            data = elf.get_section(section["sh_info"]).data()
            if len(data) not in (48, 56, 88):
                continue
            rows, labels = {}, {}
            for r in section.iter_relocations():
                symbol = symbols.get_symbol(r["r_info_sym"])
                name = symbol.name or elf.get_section(symbol["st_shndx"]).name.removeprefix(".text.")
                offset = r["r_offset"]
                rows[offset] = dict(symbol=name, length=symbol["st_size"], kind=r["r_info_type"], addend=r["r_addend"])
                if name in choices:
                    labels[offset] = choices[name][0]
                    rows[offset]["length"] = choices[name][1]
            if not labels:
                continue
            require(all(s["kind"] == 1 and s["addend"] == 0 for s in rows.values()),
                    "compiler table relocations")
            size, alignment = struct.unpack_from("<QQ", data, 8)
            require(data[:8] == bytes(8) and data[24:] == bytes(len(data)-24), "receiver")
            require(labels in ({48: "size_hint"}, {0: "drop"}, {40: "policy"}, {32: "trigger"}, {48: "flush", 80: "style"}),
                    "compiler roles")
            tables.append(dict(member=member, section=section.name, labels=labels, slots=rows,
                               size=size, alignment=alignment))
    require(sorted(t["size"] for t in tables) == [0, 8, 24, 32, 32, 32, 40], "compiler slot layouts")
    return tables


def compare(args):
    root = args.prior / PRIOR
    for filename, pin in INPUTS.items():
        require(digest((root/"harness"/HARNESS/filename).read_bytes()) == pin, "compiler inputs")
    raw = (root/"rejections.json").read_bytes()
    require(digest(raw) == REJECTED, "Wave 20 controls")
    rejected = {row[0]: row for row in json.loads(raw)["rows"]}
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "original ELF")
    _, intervals, _ = fde_extents(image)
    frames = {f["start"]: f for f in intervals if f["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    relro = elf.get_section_by_name(".data.rel.ro")
    def body(v):
        off = v - text["sh_addr"] + text["sh_offset"]
        return image[off:off+frames[v]["end"]-v]

    methods, raw_hits = {}, {}
    for role, (n, expected, choices) in SECTIONS.items():
        variants = []
        for member, symbol in choices:
            code, info = compiler(args.build, n, expected, member, symbol)
            variants.append(info)
        hits = sorted(v for v, f in frames.items() if f["end"] == v+n and body(v) == code)
        require(len(hits) == {"size_hint": 2, "drop": 4, "policy": 1, "trigger": 1, "style": 3, "flush": 3}[role],
                "complete raw census")
        methods[role] = code, dict(variants=variants, matches=hits, sha256=expected)
        raw_hits.update({q: role for q in hits})
    compiled = compiler_tables(args.build)
    slots = {slot: q for slot, info, q in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8 and relro["sh_addr"] <= slot < relro["sh_addr"]+relro["sh_size"]}
    tables = {}
    records, excluded, blob = [], [], bytearray()
    for v, role in sorted(raw_hits.items()):
        code, info = methods[role]
        n = len(code)
        native = body(v)
        require(code == native and digest(native) == info["sha256"], "unmasked comparison")
        f = frames[v]
        r = dict(start=v, end=v+n, bytes=n, fde=f["fde"], lsda=f["lsda"], role=role,
                 source_body_sha256=info["sha256"], target_body_sha256=digest(native),
                 raw_equal_bytes=n, relocation_bytes=0, controls=n*8+2)
        for index in range(8*n):
            bad = bytearray(code)
            bad[index//8] ^= 1 << (index%8)
            require(bad != native and digest(bad) != digest(native), "bit edit")
        require(code[:-1] != native and code+b"\\x00" != native, "extent controls")
        if v in rejected:
            row = rejected[v]
            require(row[1] == v+n and row[2] == "no_tier" and row[3] == len(info["matches"]),
                    "preserved earlier rejection")
            r.update(previous_rejection=row)
        slot, = [j for j, q in slots.items() if q == v]
        candidates = [(i, t, o) for i, t in enumerate(compiled) for o, label in t["labels"].items() if label == role]
        compatible, failures = [], []
        for i, t, o in candidates:
            base = slot-o
            off = base - relro["sh_addr"] + relro["sh_offset"]
            size, align = struct.unpack_from("<QQ", image, off+8)
            measured = {j: slots.get(base+j) for j in t["slots"]}
            lengths = {j: frames[vv]["end"]-vv if vv in frames else None for j, vv in measured.items()}
            mismatch = [j for j, row in t["slots"].items() if lengths[j] is None or
                        (row["length"] and lengths[j] != row["length"])]
            candidate = dict(index=i, base=base, size=size, alignment=align,
                             lengths=lengths, mismatched_lengths=mismatch, slots=measured)
            if (size, align) != (t["size"], t["alignment"]) or mismatch:
                failures.append(candidate)
                continue
            require(all(raw_hits.get(measured[j]) == label for j, label in t["labels"].items()), "paired methods")
            require((base in slots) == (0 in t["slots"]), "drop slot")
            compatible.append(candidate)
        r.update(rejected_layouts=failures)
        if not compatible:
            require(role == "drop" and v in (0x2ca45b0, 0x38ff030, 0x3d12bd0), "layout exclusion")
            excluded.append(r)
            continue
        chosen, = compatible
        tables[chosen["base"]] = chosen
        r.update(table=chosen["base"], dependency="rust-core" if role == "drop" else "vendored-crates",
                 id=f"node115-writer-dispatch-raw-{v:x}", source_offset=len(blob))
        records.append(r)
        blob.extend(code)
    require(sum("previous_rejection" in r for r in records+excluded) == 5 and
            len(records) == 11 and len(blob) == 184 and len(excluded) == 3 and len(tables) == 8,
            "selected extents")
    report = dict(target_sha256=TARGET, inputs=INPUTS, previous_rejections_sha256=REJECTED,
                  harness=HARNESS, methods={key: t for key, (_, t) in methods.items()}, records=records,
                  compiler_dispatch=compiled, tables=tables, excluded=excluded, bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "11 complete FDEs, 184 raw bytes, 3 layout exclusions, zero relocations")
