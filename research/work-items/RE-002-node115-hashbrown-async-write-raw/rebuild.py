"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
import subprocess
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
import re
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_sv1"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
}
W17 = "hl_w17_conc"
CONCURRENCY = {
    "Cargo.lock": "58eab5a97e0cba937bf4a4a5dd8c9b0a4c6ffda96c2ea936a1e93929b4d3b817",
    "Cargo.toml": "261f8c0f938be61b55d9e275c6b0a6c62097646dd3040e8ac90f8f6ed05b1f81",
    "bin_w17/Cargo.toml": "89efb17bad3fb294e0195de23da31be5f0862738c72975576c163e491892940b",
    "bin_w17/src/main.rs": "1b5fe1042030327b5d9c04d0be3bac17475d3efae17672995fb4ad2de537b39c",
    "lib_w17/Cargo.toml": "b1d0ea6bd39b47538675200361bc51311e716336d17c107cbc8befd58e8d56cc",
    "lib_w17/src/lib.rs": "d8e925c045f7e17d7030c081319ad16713d710e5519c27925f1f6390d73b3ada",
}
OBJECTS = {
    "hl_w17_conc_bin-e74d91f6e59e240d.hl_w17_conc_lib-bb689dd9aeac18cb."
    "hl_w17_conc_lib.a468ebde956241c7-cgu.13.rcgu.o.rcgu.o":
        "ba5296990476a01c3a16a1e1a30f2be852c8fafe8e072676a79d984b128e927c",
    "hl_w17_conc_bin-51c0db53a3ac8457.hl_w17_conc_lib-901f430e15995e01."
    "hl_w17_conc_lib.43361b9792fd287b-cgu.13.rcgu.o.rcgu.o":
        "4e7ec8eb2759e9cb2933384710b40aba4bccb6c96715c0c8088f49acea0e733e",
}
TOKIO = "c7d577ae452d9e17e20c42a1ceee4951c7d6b34753713b8ed4a0755891429c7a"
TLS = "6774305362da6f6602eb7889a6750dc834347a1bac58d17f5455820c450fabea"
PROBE = "2bb6a6cd2c3e35efb5909f02f49b304e4d9bbeba2f48cc4f82129053804ee07d"
SLOTS = {0: "drop_in_place", 24: "10poll_write", 32: "10poll_flush", 40: "13poll_shutdown",
         48: "19poll_write_vectored", 56: "17is_write_vectored"}
WITNESSES = {
    "H2Upgraded": (80, [0x6400950, 0x640f630, 0x64522b8, 0x6452350], (32, 56)),
    "MaybeHttpsStream": (32, [0x64008b8, 0x640f598, 0x64523e8], (56,)),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def build(args):
    for harness, inputs in [(HARNESS, INPUTS), (W17, CONCURRENCY)]:
        root = args.prior / PRIOR / "harness" / harness
        require(all(digest((root / f).read_bytes()) == pin for f, pin in inputs.items()), harness)
    paths = [p for name in OBJECTS for p in args.concurrency.glob("**/release/deps/"+name)]
    h2, = paths
    require(digest(h2.read_bytes()) == OBJECTS[h2.name], "concurrency compiler object")
    require(digest((PACKET / "rows.rs").read_bytes()) == PROBE, "probe")
    out = args.build.resolve()
    out.mkdir(parents=True, exist_ok=False)
    deps = args.target.resolve() / "x86_64-unknown-linux-gnu/release/deps"
    tokio = deps / "libtokio-d64c3af74711b971.rlib"
    tls = deps / "libhyper_tls-6213828e85ecdb72.rlib"
    require(digest(tokio.read_bytes()) == TOKIO, "tokio rlib")
    parts = subprocess.check_output(["ar", "t", tls], text=True).splitlines()
    require(parts[0] == "lib.rmeta" and all(p.endswith(".o") for p in parts[1:]), "hyper_tls rlib")
    require(digest(subprocess.check_output(["ar", "p", tls, *parts[1:]])) == TLS, "hyper_tls objects")
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in
            subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True), "rustc")
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=16", "-L", "dependency="+str(deps),
                    "-L", "dependency="+str(deps.parents[2]/"release/deps"), "--out-dir", str(out),
                    "--crate-name", "node115_async", "-Clto=thin", "-Csave-temps", "--extern",
                    "hyper_tls="+str(tls), "--extern", "tokio="+str(tokio), "rows.rs"], cwd=PACKET, check=True)
    print("H2 compiler input", h2.name)
    return [h2], sorted(out.glob("node115_async.node115_async.*.rcgu.o"))


def identify(paths, family):
    entries, tables = {}, {}
    for path in paths:
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler object")
        syms = obj.get_section_by_name(".symtab")
        relocs = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        for s in syms.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"] or s["st_value"]:
                continue
            idx = s["st_shndx"]
            section = obj.get_section(idx)
            if section.data_size != s["st_size"] or not section["sh_flags"] & 4:
                continue
            refs = []
            if idx in relocs:
                for r in relocs[idx].iter_relocations():
                    refs.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4, addend=r["r_addend"]))
            entries[s.name] = (section.data(), refs)
        for key, rel in relocs.items():
            table = obj.get_section(key)
            size = table["sh_size"]
            if not table.name.startswith(".data.rel.ro.") or size not in (64, 80, 88):
                continue
            names = {}
            sites = list(rel.iter_relocations())
            for r in sites:
                ref = syms.get_symbol(r["r_info_sym"])
                if r["r_offset"] == 72 and isinstance(ref["st_shndx"], int):
                    require(not ref["st_value"], "table start")
                    names[72] = obj.get_section(ref["st_shndx"]).name
                else:
                    names[r["r_offset"]] = ref.name or obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
            if family not in names.get(0, "") or not any("is_write_vectored" in n for n in names.values()):
                continue
            require(size not in tables and len(names) == len(sites)
                    and all(r["r_info_type"] == 1 and not r["r_addend"] for r in sites), "dispatch references")
            require(struct.unpack("<3Q", table.data()[:24]) == (0, WITNESSES[family][0], 8), "layout")
            tables[size] = (table.name, names)
    single, write = tables[64]
    _, combined = tables[88 if family == "H2Upgraded" else 80]
    require(write.keys() == SLOTS.keys() and all(text in write[k] for k, text in SLOTS.items()),
            "AsyncWrite family")
    require(write[0] == combined[0] and "9poll_read" in combined[24] and
            all(combined[k+8] == write[k] for k in SLOTS if k) and single == combined[72],
            "paired compiler tables")
    methods = {}
    for k, name in {**write, 88: combined[24]}.items():
        code, rels = entries[name]
        role = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "", name)
        methods[k] = code, dict(symbol=role, bytes=len(code), sha256=digest(code), relocations=rels)
    return methods


def analyze(args):
    sources = {family: identify(paths, family) for family, paths in zip(WITNESSES, build(args))}
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    text = obj.get_section_by_name(".text")
    bias = text["sh_offset"]-text["sh_addr"]
    ro = obj.get_section_by_name(".data.rel.ro")
    delta = ro["sh_offset"]-ro["sh_addr"]
    slots = {q: val for q, k, val in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
             if k == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    chosen, peers = {}, []
    for family, (size, bases, admitted) in WITNESSES.items():
        methods = sources[family]
        for base in bases:
            for p in (base, base+64):
                require(struct.unpack_from("<QQ", image, p+delta+8) == (size, 8), "target layout")
            require(slots[base] == slots[base+64] and slots[base+136] == base and
                    all(slots[base+k] == slots[base+k+72] for k in SLOTS if k), "linked table pair")
            witness = {}
            for k, (code, origin) in methods.items():
                q = slots[base+k]
                body = native(q)
                rel = origin["relocations"]
                comp = compare(code, body, rel) if len(body) == len(code) else None
                witness[k] = dict(start=q, bytes=len(body), sha256=digest(body), comparison=comp)
                if k not in admitted:
                    continue
                require(not rel and code == body and digest(body) == origin["sha256"], "raw equality")
                f = frames[q]
                row = chosen.setdefault(q, dict(id=f"node115-async-write-raw-{q:x}", start=q, end=f["end"],
                                               fde=f["fde"], lsda=f["lsda"], family=family, method=SLOTS[k],
                                               dependency="vendored-crates", slot=k, tables=[], bytes=len(code),
                                               source_body_sha256=origin["sha256"], target_body_sha256=digest(body),
                                               raw_equal_bytes=len(code), relocation_bytes=0))
                require(row["family"] == family and row["slot"] == k, "shared dispatch role")
                row["tables"].append(base)
            for k in (0, 48):
                require(witness[k]["comparison"] and witness[k]["comparison"]["relocation_qualified"],
                        "drop or vectored neighbor "+hex(base)+" "+str(k))
            if family == "MaybeHttpsStream":
                for k in (24, 32, 88):
                    require(witness[k]["comparison"]["relocation_qualified"], "TLS dispatch control")
                require(witness[40]["bytes"] == 98 and methods[40][1]["bytes"] == 79, "TLS shutdown miss")
            peers.append(dict(family=family, table=base, slots=witness))
    bodies, records = bytearray(), []
    for v, item in sorted(chosen.items()):
        code = sources[item["family"]][item["slot"]][0]
        for i in range(8*len(code)):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native(v) and digest(bad) != item["target_body_sha256"], "bit control")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        item.update(source_offset=len(bodies), controls=8*len(code)+2)
        bodies.extend(code)
        records.append(item)
    require(len(records) == 9 and len(bodies) == 45, "raw scope")
    excluded = {}
    for family, (_, _, selected) in WITNESSES.items():
        for k in selected:
            code = sources[family][k][0]
            aliases = sorted(v for v, f in frames.items() if v not in chosen
                             and f["end"] == v+len(code) and native(v) == code)
            excluded[family+" "+SLOTS[k]] = aliases
    require(0x2e4beb0 in excluded["H2Upgraded 10poll_flush"] and
            struct.unpack_from("<QQ", image, delta+0x6452488) == (96, 8), "other layout")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records, compiler_inputs=OBJECTS,
                  methods={name: {k: m[1] for k, m in values.items()} for name, values in sources.items()},
                  peers=peers, excluded=excluded)
    print("9 FDEs, 45/45 raw bytes, 7 paired tables")
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("concurrency", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
