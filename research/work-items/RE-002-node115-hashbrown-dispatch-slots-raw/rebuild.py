"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
import subprocess
from collections import defaultdict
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
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_sv1"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
INPUTS_RAW = {
    "anyhow-7775a4a1ea2c7c94": "729c08b832ffab7ce3b5122931fa5d03bb75d479efe8c86715d7fd1c3ce778d5",
    "bytes-d261ede992934e1d": "d210cc3e538490a181650963aa8f308b5a8999bf2c441a425f1ef848ce37be51",
    "http_body-883e570fc92a8495": "6e738db196d74fc20846361e26005a5e4ff2e1f766b3761accfbff07a2de1058",
    "tikv_jemallocator-25c9d07a6f09e7d1": "0ba3257d4e7f0caee99459c88861eece7d3ce480f73272e6243fcbec863854fa",
}
MEMBERS = {
    "thinlto_sv1-eefa8ce319e0a58e.axum_core-33751e78ac53745a.axum_core.6835edf22bc1479b-cgu.1.rcgu.o.rcgu.o":
        "dd313653446a1c43bbef673c4e1ffb8ea2bb93b4a63fa80b22e9f44409b9e23f",
    "thinlto_sv1-eefa8ce319e0a58e.log4rs-da0b74a4471f71a1.log4rs.47a507694295924e-cgu.15.rcgu.o.rcgu.o":
        "8926824b342f16e2add14cf2e5387ed62549a6a0c70b004902fed1060a50c75f",
}
ROLES = {
    "Full": {32: "poll_trailers", 40: "is_end_stream"},
    "Empty": {24: "poll_data", 32: "poll_trailers", 40: "is_end_stream"},
    "String": {32: "poll_trailers", 40: "is_end_stream", 48: "size_hint"},
    "Anyhow": {0: "drop_in_place"},
    "Threshold": {32: "filter"},
}
STARTS = {
    0x146ad50, 0x146ad60, 0x146ad70, 0x146ad80, 0x146ad90, 0x2ce1c50, 0x2ce1c60,
    0x2ce1c70, 0x2ce1c80, 0x2ce1d70, 0x2ce1d80, 0x15b49e0, 0x154f290, 0x158a130,
    0x15ab120, 0x1693220, 0x16e69a0, 0x2308110, 0x26ade70, 0x29ec070, 0x3d08de0,
    0x477e2a0, 0x4df41b0, 0x562fba0, 0x57e15f0, 0x5a49fc0,
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def build(target, out):
    deps = target.resolve()/"x86_64-unknown-linux-gnu/release/deps"
    require(digest((PACKET/"rows.rs").read_bytes()) ==
            "c812d70b109b7505d2ba170a7b07c5b9b17d5af85a84d257e36c683d720ec771", "probe")
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in
            subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True), "compiler")
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-L", "dependency="+str(deps),
             "-L", "dependency="+str(deps.parents[2]/"release/deps"), "--out-dir", str(out),
             "--crate-name", "node115_dispatch", "-Clto=thin", "-Csave-temps"]
    for name, sha in INPUTS_RAW.items():
        lib = deps/("lib"+name+".rlib")
        require(digest(lib.read_bytes()) == sha, name)
        flags.extend(("--extern", name.split("-")[0]+"="+str(lib)))
    subprocess.run(flags+["rows.rs"], cwd=PACKET, check=True)
    objects = list(sorted(out.glob("node115_dispatch.node115_dispatch.*.rcgu.o")))
    objects += list(sorted(out.glob("node115_dispatch.anyhow-*.rcgu.o")))
    for name, pin in MEMBERS.items():
        require(digest((deps / name).read_bytes()) == pin, name)
        objects.append(deps / name)
    return load(sorted(objects, key=lambda p: p.name))


def load(paths):
    methods, tables = {}, []
    for path in paths:
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "compiler object")
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        symbols = obj.get_section_by_name(".symtab")
        rel = {s['sh_info']: s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA'}

        def references(idx):
            if idx not in rel:
                return []
            refs = []
            for r in rel[idx].iter_relocations():
                sym = symbols.get_symbol(r['r_info_sym'])
                name = sym.name or obj.get_section(sym['st_shndx']).name.removeprefix('.text.')
                refs.append(dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'], symbol=name))
            return refs

        for s in symbols.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                continue
            name, j = s.name, s['st_shndx']
            code = obj.get_section(j).data()
            if len(code) != s['st_size'] or s['st_value']:
                continue
            require(obj.get_section(j)["sh_flags"] & 4, "executable section")
            require(name not in methods or methods[name][:2] == (code, references(j)), "conflicting symbol")
            methods[name] = (code, references(j), path.name)
        for idx in rel:
            s = obj.get_section(idx)
            if not s.name.startswith('.data.rel.ro.') or s['sh_size'] not in (32, 40, 56):
                continue
            refs = references(idx)
            ids = ' '.join(r['symbol'] for r in refs)
            layout = struct.unpack_from('<QQ', s.data(), 8)
            if 'MapErr' in ids and s['sh_size'] == 56:
                role = {0: 'Empty', 32: 'Full', 24: 'String'}.get(layout[0])
            elif 'ThresholdFilter' in ids:
                role = 'Threshold'
            elif 'anyhow' in ids and 'Debug' in ids and layout == (8, 8):
                role = 'Anyhow'
            else:
                continue
            if role:
                require(all(r["kind"] == 1 and not r["addend"] for r in refs), "absolute vtable references")
                require(s.data()[:8] == bytes(8) and not any(s.data()[24:]), "vtable placeholders")
                tables.append(dict(role=role, member=path.name, section=s.name, layout=layout, refs=refs))
    return methods, tables


def analyze(args):
    root = args.prior/PRIOR
    for name, pin in INPUTS.items():
        require(digest((root/"harness"/HARNESS/name).read_bytes()) == pin, "harness "+name)
    prior = (root/"rejections.json").read_bytes()
    require(digest(prior) == REJECTED, "earlier rejections")
    rejected = {r[0]: r for r in json.loads(prior)["rows"]}
    methods, tables = build(args.target, args.build)
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target digest")
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    ro = elf.get_section_by_name(".data.rel.ro")
    text = elf.get_section_by_name(".text")
    tbase = text["sh_offset"] - text["sh_addr"]
    rbase = ro["sh_offset"] - ro["sh_addr"]
    slots = {s: a for s, k, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8 and ro["sh_addr"] <= s < ro["sh_addr"] + ro["sh_size"]}
    reverse = defaultdict(list)
    for s, a in slots.items():
        reverse[a].append(s)

    def native(v):
        return image[tbase+v:tbase+frames[v]["end"]]

    active = {}
    accepted = set()
    rejected_tables = []
    require(digest(native(0x1457040)) == "765c5bf4d0d35f76dcefe0831a321cf6f31c726f320d6e9ee96f17fc3da3f77d",
            "previously registered Debug helper")
    require(0x1457049 + struct.unpack_from("<i", native(0x1457040), 5)[0] == 0x64dfc18, "Debug GOT")
    for table in tables:
        role = table["role"]
        names = {r["offset"]: r["symbol"] for r in table["refs"]}
        offsets = sorted(names)
        expected = {"Empty": [24, 32, 40, 48], "Threshold": [24, 32], "Anyhow": [0, 24]}
        require(offsets == expected.get(role, [0, 24, 32, 40, 48]) and len(offsets) == len(table["refs"]),
                "method inventory")
        for k, label in ROLES[role].items():
            require(label in names[k], "symbol role")
        if role in ("Threshold", "Anyhow"):
            require("Debug" in names[24], "adjacent Debug witness")
        else:
            require(all(label in names[o] for o, label in
                        [(24, "poll_data"), (32, "poll_trailers"), (40, "is_end_stream"), (48, "size_hint")]),
                    "Body method order")
        evidence = table["sources"] = {}
        candidates = set()
        for k, name in sorted(names.items()):
            code, rel, member = methods[name]
            info = evidence[k] = dict(symbol=name, member=member, bytes=len(code), sha256=digest(code),
                                      relocations=rel)
            if k not in ROLES[role]:
                continue
            require(not rel, "unplaced STT_FUNC has code relocations")
            hits = sorted(q for q, f in frames.items() if f["end"] == q+len(code) and native(q) == code)
            info["raw_hits"] = hits
            candidates.update(s-k for v in hits for s in reverse.get(v, []))
        table["accepted"] = []
        for base in sorted(candidates):
            reason = None
            row = dict(member=table["member"], role=role, address=base)
            if not ro["sh_addr"] <= base <= ro["sh_addr"]+ro["sh_size"]-offsets[-1]-8:
                reason = "outside .data.rel.ro"
            elif struct.unpack_from("<QQ", image, base+rbase+8) != table["layout"]:
                reason = "receiver"
            elif (base in slots) != (0 in offsets) or (0 not in offsets and any(image[base+rbase:base+rbase+8])):
                reason = "drop presence"
            else:
                witness = row["adjacent"] = {}
                for k, name in sorted(names.items()):
                    q = slots.get(base+k)
                    code, rel, _ = methods[name]
                    if k == 24 and role == "Anyhow" and q != 0x1457040:
                        reason = "different Debug helper"
                        break
                    if q not in frames or frames[q]["end"] != q+len(code):
                        reason = "neighbor extent"
                        break
                    observed = native(q)
                    comp = compare(code, observed, rel)
                    witness[k] = dict(target=q, sha256=digest(observed), comparison=comp)
                    if not comp["relocation_qualified"]:
                        reason = "neighbor mismatch"
                        break
            if reason:
                rejected_tables.append(dict(row, reason=reason))
                continue
            table["accepted"].append(row)
            for k, label in ROLES[role].items():
                q = slots[base+k]
                code, rel, _ = methods[names[k]]
                require(not rel and code == native(q), "direct compiler equality")
                accepted.add(q)
                if q not in STARTS:
                    continue
                if q not in active:
                    f = frames[q]
                    active[q] = dict(start=q, end=f["end"], fde=f["fde"], lsda=f["lsda"], role=role,
                                     method=label, address=base, offset=k, symbols=[], bytes=len(code),
                                     raw_equal_bytes=len(code), relocation_bytes=0,
                                     source_body_sha256=digest(code), target_body_sha256=digest(native(q)),
                                     dependency="rust-core" if role == "Anyhow" else "vendored-crates",
                                     id=f"node115-dispatch-slots-raw-{q:x}")
                record = active[q]
                require((record["role"], record["address"], record["offset"]) == (role, base, k), "alias")
                record["symbols"].append(names[k])
                if q in rejected:
                    item = rejected[q]
                    require(item[1] == record["end"] and item[2] == "no_tier", "previous rejection")
                    record["previous_rejection"] = item
    require(set(active) == STARTS, "missing "+str([hex(q) for q in STARTS-set(active)]))
    records, bodies = [], bytearray()
    for q, record in sorted(active.items()):
        code, rel, _ = methods[record["symbols"][0]]
        for i in range(8*len(code)):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native(q) and digest(bad) != record["target_body_sha256"], "single bit")
        require(code[:-1] != native(q) and code+b"\x00" != native(q), "extent changes")
        record.update(source_offset=len(bodies), controls=len(code)*8+2)
        bodies.extend(code)
        records.append(record)
    require(len(records) == 26 and len(bodies) == 234, "scope")
    require(sum("previous_rejection" in r for r in records) == 18, "historical no-tier controls")
    require(any(r["role"] == "Full" and r["address"] == 0x63f8240 and r["reason"] == "neighbor mismatch"
                and r["adjacent"][24]["comparison"]["raw_equal_bytes"] == 38 for r in rejected_tables),
            "Full probe with different machine code must fail")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records,
                  tables=tables, rejected=rejected_tables, excluded=sorted(accepted-STARTS))
    print(len(records), len(bodies), len(rejected_tables), len(accepted-STARTS),
          sum("previous_rejection" in r for r in records))
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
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
