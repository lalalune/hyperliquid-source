"""Compare complete compiler outputs to node #115 without any placement or normalization."""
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
HARNESS = "RE-002-node115-thinlto-wave2-census"
INPUTS = {
    "w2a/Cargo.toml": "89a1de2bcc776095cbff6b51b2b0b97b6f2c477f904f9d624a3861c9438a5b58",
    "w2a/Cargo.lock": "1bb8bb0c0f674ca880451052cbc2d9a81b643ad0f38324dca4d93e1b38b5c0a8",
    "w2a/src/main.rs": "690513db44f72968baeb2ac2c7c2c34e2f9aa7a44ab4f307a2906e00ec990f45",
    "w2b/Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    "w2b/Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    "w2b/src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
OBJECTS = {
    "probe.1": ("error_probe.*-cgu.1.rcgu.o", "c1e4768ab28f64cabff194774adcac4cda6e809f0328570470bad4e3d65295d3"),
    "probe.2": ("error_probe.*-cgu.2.rcgu.o", "fcf5a05d7cb503eab572d353375dc62dc033f8ed1482287919b0d3085e031dcb"),
    "probe.3": ("error_probe.*-cgu.3.rcgu.o", "1c0ae6fba6880ff81f29919a5ed96d76232e10eee1ef10693c08f2a3cad14005"),
    "alloy": ("alloy_consensus-*.alloy_consensus.*-cgu.13.rcgu.o.rcgu.o", "19608674a868e22379b69e7b4e74597d9c5effc574913e232d032634762a6e6a"),
    "shlex": ("shlex-*.shlex.*-cgu.0.rcgu.o.rcgu.o", "790971a8335799c76c937261f359e35b493732228fb04c91cb973f8dd81e862e"),
}
ROLES = {48: "source", 72: "cause", 80: "provide"}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(path, pin):
    raw = path.read_bytes()
    require(digest(raw) == pin, "compiler object")
    elf = ELFFile(BytesIO(raw))
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "compiler ELF")
    rel = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    require(all(s["sh_type"] != "SHT_REL" for s in elf.iter_sections()), "explicit addends")
    return elf, elf.get_section_by_name(".symtab"), rel


def build(target):
    tool = ["rustc", "+1.95.0"]
    version = subprocess.check_output(tool+["-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler version")
    require(digest((PACKET / "probe.rs").read_bytes()) ==
            "7afba7041c8787870d4cc9e43c031321f08ce8999aaff09eaa0aa2cbece576d4", "probe")
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    with TemporaryDirectory() as out:
        common = tool + [
            "--crate-name", "error_probe", "--edition", "2021", "--target", "x86_64-unknown-linux-gnu",
            "-C", "opt-level=3", "-C", "overflow-checks=yes",
            "-L", f"dependency={deps}", "-L", f"dependency={target}/release/deps",
            "--extern", f"alloy_consensus={deps}/liballoy_consensus-18e5f47d3dafbbb8.rlib",
            "--extern", f"shlex={deps}/libshlex-3fe4bea80ac48194.rlib",
        ]
        trial = Path(out) / "trial.o"
        subprocess.run(common + ["-C", "lto=fat", "-C", "codegen-units=1", "--emit=obj",
                                 "probe.rs", "-o", trial], cwd=PACKET, check=True)
        _, symbols, _ = compiler(trial, "6bc563a4d27796cdf55d7bd860760922e7378eb2165231822e29f952074bec8c")
        names = [s for s in symbols.iter_symbols() if any(t in s.name for t in ("QuoteError", "InvalidSignatureS"))]
        require([s["st_size"] for s in names if "fmt..Debug" in s.name] == [21, 21], "trial Debug")
        require([s["st_shndx"] for s in names if "fmt..Display" in s.name] == ["SHN_UNDEF"]*2, "trial Display")
        print("rejected object-only trial", digest(trial.read_bytes()), "Debug 21,21 Display unresolved")
        subprocess.run(common + ["-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps",
                                 "--out-dir", out, "probe.rs"], cwd=PACKET, check=True)
        return list(read(Path(out)))


def read(target):
    objects, members = {}, {}
    for cgu, (pattern, pin) in OBJECTS.items():
        path, = sorted(target.glob("error_probe."+pattern))
        members[cgu] = path.name
        objects[cgu] = compiler(path, pin)
    elf, syms, rel = objects["probe.1"]

    def name(s):
        return s.name or elf.get_section(s["st_shndx"]).name.removeprefix(".text.")

    def slots(index):
        rows = list(rel[index].iter_relocations())
        require(all(r["r_info_type"] == 1 and not r["r_addend"] for r in rows), "compiler slots")
        return {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in rows}

    for i in rel:
        sec = elf.get_section(i)
        if not sec.name.startswith(".data.rel.ro.") or sec.data_size != 88:
            continue
        refs = slots(i)
        if 24 not in refs or not any(t in name(refs[24]) for t in ("InvalidSignatureS", "QuoteError")):
            continue
        require(set(refs) == set(range(24, 88, 8)), "Error slots")
        layout = struct.unpack_from("<QQ", sec.data(), 8)
        idx = refs[40]["st_shndx"]
        aux = elf.get_section(idx)
        pair = slots(idx)
        require(aux.data_size == 32 and struct.unpack_from("<QQ", aux.data(), 8) == layout
                and pair.keys() == {24} and name(pair[24]) == name(refs[32]), "Display slots")
        codes, symbols, constants = {}, {}, {}
        for k in sorted(set(refs)-{40}):
            symbol = name(refs[k])
            (cgu, fn), = [(u, s) for u, (_, table, _) in objects.items()
                          for s in table.get_symbol_by_name(symbol) or [] if isinstance(s["st_shndx"], int)]
            obj, table, relocations = objects[cgu]
            ix = fn["st_shndx"]
            section = obj.get_section(ix)
            code = section.data()
            require(fn["st_info"]["type"] == "STT_FUNC" and not fn["st_value"]
                    and fn["st_size"] == len(code) and section["sh_flags"] & 4, "whole method")
            fields = []
            if ix in relocations:
                for r in relocations[ix].iter_relocations():
                    off = r["r_offset"]
                    fields.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=r["r_addend"]))
                    if r["r_info_type"] != 2 or r["r_addend"] != -4:
                        continue
                    ref = table.get_symbol(r["r_info_sym"])
                    if not isinstance(ref["st_shndx"], int):
                        continue
                    data = obj.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
                    if k in (56, 64):
                        constants[k] = (off, data[:16 if k == 56 else 40])
                    elif k in (24, 32) and code[off+4:off+5] == b"\xba" and k not in constants:
                        size, = struct.unpack_from("<I", code, off+5)
                        value = data[:size]
                        require(len(value) == size and 0 < size < 100, "label")
                        constants[k] = (off, value)
            require(k not in ROLES or (not fields and "core5error5Error" in symbol), "raw method")
            codes[k] = code
            symbols[k] = dict(symbol=symbol, cgu=cgu, bytes=len(code), sha256=digest(code), relocations=fields)
        tag = constants[24][1].decode("ascii")
        receiver = "QuoteError" if tag == "Nul" else tag
        require(receiver in symbols[24]["symbol"] and receiver in symbols[32]["symbol"], "receiver label")
        yield codes, constants, dict(table=sec.name, display=aux.name, layout=layout, name=tag,
                                     members=members, symbols=symbols)


def analyze(args):
    prior = args.prior / PRIOR
    root = PACKET.parent / HARNESS
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    compiler_tables = build(args.target.resolve())
    require(len(compiler_tables) == 2, "compiler table count")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    ro = obj.get_section_by_name(".data.rel.ro")
    data = obj.get_section_by_name(".rodata")
    text = obj.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    slots = {q: v for q, kind, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
             if kind == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}

    def layout(p):
        return struct.unpack_from("<QQ", image, p+ro["sh_offset"]-ro["sh_addr"]+8)

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    results, chosen = [], {}
    for codes, constants, source in compiler_tables:
        accepted, failed = [], []
        for pos, v in sorted(slots.items()):
            if v not in frames or frames[v]["end"]-v != len(codes[24]):
                continue
            base = pos-24
            display = slots.get(base+40)
            if not display or base in slots or display in slots or slots.get(display+24) != slots.get(base+32):
                continue
            if layout(base) != source["layout"] or layout(display) != layout(base):
                continue
            if not all(slots.get(base+k) in frames for k in codes):
                continue
            evidence = {}
            for k, code in codes.items():
                q = slots[base+k]
                body = native(q)
                rels = source["symbols"][k]["relocations"]
                score = compare(code, body, rels) if len(code) == len(body) else None
                evidence[k] = dict(start=q, bytes=len(body), sha256=digest(body), comparison=score)
            differences = [k for k, w in evidence.items() if not (w["comparison"] or {}).get("relocation_qualified")]
            if differences:
                failed.append(dict(base=base, methods=differences))
                continue
            refs = {}
            for k, (off, code) in constants.items():
                q = slots[base+k]
                a = q+off+4+struct.unpack_from("<i", native(q), off)[0]
                require(data["sh_addr"] <= a <= data["sh_addr"]+data["sh_size"]-len(code), "target literal")
                start = a-data["sh_addr"]+data["sh_offset"]
                value = image[start:start+len(code)]
                refs[k] = dict(offset=off, address=a, source=code.hex(), target=value.hex())
            mismatch = [k for k, r in refs.items() if r["source"] != r["target"]]
            if any(k != 56 for k in mismatch):
                failed.append(dict(base=base, literals=mismatch))
                continue
            accepted.append(dict(base=base, display=display, methods=evidence, literals=refs))
            for k, role in ROLES.items():
                q = slots[base+k]
                require(native(q) == codes[k], "raw compiler entry")
                chosen.setdefault(q, []).append((codes[k], dict(base=base, slot=k, role=role, family=source["name"])))
        print(source["name"], [hex(t["base"]) for t in accepted], "rejected", len(failed), "constants", list(constants))
        results.append(dict(compiler=source, accepted=accepted, failed=failed))
    require(all(len(r["accepted"]) == 1 and len(r["failed"]) == 24 for r in results), "pair controls")
    for row in results:
        items = row["accepted"][0]["literals"]
        require(items.keys() == {24, 32, 56, 64}, "witness set")
        require(items[56]["source"] != items[56]["target"], "TypeId diagnostic")
    records, blob = [], bytearray()
    for v, candidates in sorted(chosen.items()):
        if v in (0x14c5870, 0x14c5890):
            continue
        refs = [r for _, r in candidates]
        code = candidates[0][0]
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit mutation")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        frame = frames[v]
        row = dict(id=f"node115-shlex-alloy-error-slots-raw-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], bytes=len(code), source_offset=len(blob),
                   source_body_sha256=digest(code), target_body_sha256=digest(native(v)),
                   raw_equal_bytes=len(code), relocation_bytes=0, dependency="rust-core",
                   roles=sorted({r["role"] for r in refs}), references=refs)
        if v in rejected:
            row.update(previous_rejection=rejected[v])
        records.append(row)
        blob.extend(code)
    require(len(records) == 4 and len(blob) == 10, "full extents")
    require(all("previous_rejection" in r for r in records), "prior controls")
    print("FDEs", len(records), "raw bytes", len(blob), "prior controls", sum("previous_rejection" in r for r in records))
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, tables=results,
                  prior_rejections_sha256=REJECTED)
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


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
