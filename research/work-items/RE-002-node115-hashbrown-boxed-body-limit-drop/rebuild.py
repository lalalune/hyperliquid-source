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
    "body": {
        "probe.0": ("error_probe.*-cgu.0.rcgu.o", "6d1d475fa9f0a523bc6499d0bd4ee57112d03ed391f13198598a7bdeab318e2e"),
        "probe.1": ("error_probe.*-cgu.1.rcgu.o", "d00ebefbee69c91f2e2856d08fa703bceb922bf7ef81d9d9d44bcc318b149740"),
        "crate": ("http_body-*.http_body.*-cgu.0.rcgu.o.rcgu.o", "317db2b1c65cb6a6f4d91102705b3428f98c819fa4776d8e034b4a4c57f93cb0"),
    },
    "util": {
        "probe.0": ("error_probe.*-cgu.0.rcgu.o", "10f93b2859a21c50b693f580e1757002aa81849924b129fb082c2e7174ac20c2"),
        "probe.1": ("error_probe.*-cgu.1.rcgu.o", "2d946f2c2545d1bbc85cd79ed39c0699393c6dfe34f9a865b71a8b0d6c962f85"),
        "crate": ("http_body_util-*.http_body_util.*-cgu.0.rcgu.o.rcgu.o", "0be8e32011743eba8aa23ae5cac36ca1a2eb2049b09a792e2cfe4d2b73d2303c"),
    },
}
ROLES = {0: "drop_in_place"}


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
            "249ac9f93f4981d444de22d123b0cc148b7ae160a43dfeabf9d38c6f2b7d636f", "probe")
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    for variant in OBJECTS:
        with TemporaryDirectory() as out:
            args = tool + [
                "--cfg", variant, "--crate-name", "error_probe", "--edition", "2021", "--target",
                "x86_64-unknown-linux-gnu", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps", "--out-dir", out,
                "-L", f"dependency={deps}", "-L", f"dependency={target}/release/deps",
                "--extern", f"http_body={deps}/libhttp_body-eee84679f0b84281.rlib",
                "--extern", f"http_body_util={deps}/libhttp_body_util-070d047a9b50bbd4.rlib", "probe.rs",
            ]
            subprocess.run(args, cwd=PACKET, check=True)
            yield from read(Path(out), variant)


def read(target, variant):
    objects, members = {}, {}
    for cgu, (pattern, pin) in OBJECTS[variant].items():
        path, = sorted(target.glob("error_probe."+pattern))
        members[cgu] = path.name
        objects[cgu] = compiler(path, pin)
    elf, syms, rel = objects["probe.0"]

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
        if 0 not in refs or "LengthLimitError" not in name(refs[0]):
            continue
        require(set(refs) == {0, *range(24, 88, 8)}, "Error slots")
        layout = struct.unpack_from("<QQ", sec.data(), 8)
        idx = refs[40]["st_shndx"]
        aux = elf.get_section(idx)
        pair = slots(idx)
        require(aux.data_size == 32 and struct.unpack_from("<QQ", aux.data(), 8) == layout
                and pair.keys() == {0, 24} and name(pair[24]) == name(refs[32])
                and name(pair[0]) == name(refs[0]) and layout == (8, 8), "Display slots")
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
                    container = obj
                    if not isinstance(ref["st_shndx"], int):
                        (container, ref), = [(e, s) for e, t, _ in objects.values()
                                             for s in t.get_symbol_by_name(ref.name) or []
                                             if isinstance(s["st_shndx"], int)]
                    data = container.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
                    if k in (56, 64):
                        constants[k] = (off, data[:16 if k == 56 else 40])
                    elif k in (24, 32) and code[off+4:off+5] == b"\xba" and k not in constants:
                        size, = struct.unpack_from("<I", code, off+5)
                        value = data[:size]
                        require(len(value) == size and 0 < size < 100, "label")
                        constants[k] = (off, value)
            require(k not in ROLES or (not fields and "core3ptr" in symbol and
                    "drop_in_place$LT$alloc..boxed..Box" in symbol), "raw method")
            codes[k] = code
            symbols[k] = dict(symbol=symbol, cgu=cgu, bytes=len(code), sha256=digest(code), relocations=fields)
        tag = constants[24][1].decode("ascii")
        require(tag == "LengthLimitError" and constants[32][1] == b"length limit exceeded", "labels")
        receiver = "http_body" if variant == "body" else "http_body_util"
        require(receiver+"..limited.."+tag in symbols[0]["symbol"], "receiver type")
        yield codes, constants, dict(table=sec.name, display=aux.name, layout=layout, name=receiver,
                                     members=members, symbols=symbols)


def analyze(args):
    prior = args.prior / PRIOR
    root = PACKET.parent / HARNESS
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    compiler_tables = list(build(args.target.resolve()))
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
            if not display or slots.get(display+24) != slots.get(base+32) or slots.get(base) != slots.get(display):
                continue
            if layout(display) != layout(base) or not all(slots.get(base+k) in frames for k in codes if k):
                continue
            evidence = {}
            for k, code in codes.items():
                if not k and base not in slots:
                    continue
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
            if layout(base) != source["layout"] or not slots.get(base):
                failed.append(dict(base=base, display=display, layout=layout(base),
                                   drop=slots.get(base), methods=evidence, literals=refs))
                continue
            require(set(evidence) == set(codes), "all compiler methods")
            accepted.append(dict(base=base, display=display, methods=evidence, literals=refs))
            for k, role in ROLES.items():
                q = slots[base+k]
                require(native(q) == codes[k], "raw compiler entry")
                chosen.setdefault(q, []).append((codes[k], dict(base=base, slot=k, role=role, family=source["name"])))
        print(source["name"], [hex(t["base"]) for t in accepted], "rejected", len(failed), "constants", list(constants))
        results.append(dict(compiler=source, accepted=accepted, failed=failed))
    require(all(len(r["accepted"]) == 1 for r in results), "pair controls")
    for row in results:
        items = row["accepted"][0]["literals"]
        require(items.keys() == {24, 32, 56, 64}, "witness set")
        require(items[56]["source"] != items[56]["target"], "TypeId diagnostic")
        control, = [f for f in row["failed"] if "layout" in f]
        require(control["drop"] is None and control["layout"] == (0, 1), "unboxed control")
        require(all(items[k] == control["literals"][k] for k in (24, 32)), "shared strings")
        print("unboxed", hex(control["base"]), "excluded", control["layout"], "no drop")
    records, blob = [], bytearray()
    for v, candidates in sorted(chosen.items()):
        refs = [r for _, r in candidates]
        code = candidates[0][0]
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit mutation")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        frame = frames[v]
        row = dict(id=f"node115-boxed-body-limit-drop-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], bytes=len(code), source_offset=len(blob),
                   source_body_sha256=digest(code), target_body_sha256=digest(native(v)),
                   raw_equal_bytes=len(code), relocation_bytes=0, dependency="rust-core",
                   roles=sorted({r["role"] for r in refs}), references=refs)
        if v in rejected:
            row.update(previous_rejection=rejected[v])
        records.append(row)
        blob.extend(code)
    require(len(records) == 1 and len(blob) == 1, "full extents")
    entry = records[0]
    require(entry["previous_rejection"][2] == "no_tier" and len(entry["references"]) == 2, "controls")
    require({q for q, v in slots.items() if v == entry["start"]} ==
            {results[0]["accepted"][0][k] for k in ("base", "display")}, "drop references")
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
