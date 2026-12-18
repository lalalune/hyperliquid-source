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
WAVE3 = "RE-002-node115-thinlto-wave3-census/w3_revm41/"
INPUTS = {
    HARNESS+"Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    HARNESS+"Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    HARNESS+"src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557",
    WAVE3+"Cargo.toml": "8e90f698f3a72f9c58cd458e9b0467ce2afe13e5cb652e004dd8e87f586fa5f1",
    WAVE3+"Cargo.lock": "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1",
    WAVE3+"src/main.rs": "9ba7b693ba67935cdafe82414beef8e7d0651ffa6c10b0af4ef8a80352ad3e8f",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
VARIANTS = {
    "lz4": ("lz4_flex", "0.11.6", "23855fb5693a9351", "DecompressError"),
    "http_error": ("http", "0.2.12", "c1da3f503e4f8136", "http..error..Error"),
    "rpc": ("jsonrpsee_types", "0.26.0", "ba7f5d711eba8ca6", "ErrorObject"),
    "ethers": ("ethers_core", "2.0.14", "30634116305346b0", "Eip712Error"),
}
SITES = {
    "lz4": ((0x6496738,), (24, 32)),
    "http_error": ((0x640a100, 0x6444728), (32, 48, 72)),
    "rpc": ((0x64094b8, 0x64bebe8), (24,)),
    "ethers": ((0x64843e0,), (24, 32, 48, 72)),
}
ROLES = {24: "Debug::fmt", 32: "Display::fmt", 48: "Error::source", 72: "Error::cause"}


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
            "43d14497c84c2ff37cf5c080365cffd83bd274e706d89dd9608d69e88e671c15", "probe")
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    objects = json.loads((PACKET / "objects.json").read_bytes())
    for cfg, (crate, semver, variant, label) in VARIANTS.items():
        info = (deps / f"{crate}-{variant}.d").read_bytes()
        package = crate if crate == "lz4_flex" else crate.replace("_", "-")
        require(f"{package}-{semver}/src/lib.rs".encode() in info, "release source")
        with TemporaryDirectory() as out:
            args = tool + [
                "--cfg", cfg, "--crate-name", "error_probe", "--edition", "2021", "--target", "x86_64-unknown-linux-gnu",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                "-C", "codegen-units=16", "-C", "save-temps", "--out-dir", out,
                "-L", f"dependency={deps}", "-L", f"dependency={target}/release/deps",
                "--extern", f"{crate}={deps}/lib{crate}-{variant}.rlib", "probe.rs",
            ]
            subprocess.run(args, cwd=PACKET, check=True)
            units = {name: compiler(Path(out) / name, pin) for name, pin in objects[variant].items()}
            yield cfg, units, read(units, label)


def read(units, label):
    def slots(unit, table):
        elf, sym, rel = units[unit]
        result = {}
        for r in rel[table].iter_relocations():
            require(r["r_info_type"] == 1 and not r["r_addend"], "absolute pointer")
            s = sym.get_symbol(r["r_info_sym"])
            name = s.name or elf.get_section(s["st_shndx"]).name.removeprefix(".text.")
            result[r["r_offset"]] = (name, s["st_shndx"])
        return result

    def method(owner, name):
        local = units[owner][1].get_symbol_by_name(name) or []
        defined = [s for s in local if isinstance(s["st_shndx"], int)]
        if not defined:
            (owner, fn), = [(n, s) for n, (_, sym, _) in units.items()
                            for s in sym.get_symbol_by_name(name) or [] if isinstance(s["st_shndx"], int)]
        else:
            fn, = defined
        elf, sym, rel = units[owner]
        ix = fn["st_shndx"]
        section = elf.get_section(ix)
        code = section.data()
        require(fn["st_info"]["type"] == "STT_FUNC" and not fn["st_value"] and
                fn["st_size"] == len(code) and section["sh_flags"] & 4, "whole section")
        fields, refs = [], {}
        if ix in rel:
            for row in rel[ix].iter_relocations():
                offset = row["r_offset"]
                reference = sym.get_symbol(row["r_info_sym"])
                addr = reference["st_shndx"]
                label = reference.name or elf.get_section(addr).name
                fields.append(dict(offset=offset, width=4, kind=row["r_info_type"],
                                   addend=row["r_addend"], symbol=label))
                target = owner
                if not isinstance(addr, int) and label.startswith("anon."):
                    (target, reference), = [(n, s) for n, (_, t, _) in units.items()
                                            for s in t.get_symbol_by_name(label) or []
                                            if isinstance(s["st_shndx"], int)]
                    addr = reference["st_shndx"]
                if isinstance(addr, int):
                    target_obj = units[target][0].get_section(addr)
                    value = target_obj.data()[reference["st_value"]:]
                    if reference["st_size"]:
                        value = value[:reference["st_size"]]
                    refs[offset] = (target, addr, value)
        meta = dict(symbol=name, object=owner, bytes=len(code), sha256=digest(code), relocations=fields)
        return code, meta, refs, ix

    pairs = [(o, i) for o, (elf, _, rel) in units.items() if o.startswith("error_probe.error_")
             for i in rel if elf.get_section(i).data_size == 88
             and elf.get_section(i).name.startswith(".data.rel.ro.")
             and label in slots(o, i).get(24, ("",))[0]]
    (owner, ix), = pairs
    elf = units[owner][0]
    sec = elf.get_section(ix)
    refs = slots(owner, ix)
    require(refs.keys() - {0} == set(range(24, 88, 8)), "compiler Error")
    display = refs.pop(40)[1]
    alt = elf.get_section(display)
    require(alt.data_size == 32 and alt.data()[0:24] == sec.data()[0:24] and
            slots(owner, display)[24] == refs[32], "compiler Display")
    layout = struct.unpack_from("<QQ", sec.data(), 8)
    return layout, {k: method(owner, key) for k, (key, _) in refs.items()}


def analyze(args):
    prior = args.prior / PRIOR
    root = PACKET.parent
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    trials = list(build(args.target.resolve()))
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

    def dest(q, off, code=None):
        value = native(q) if code is None else code
        return q + off + 4 + struct.unpack_from("<i", value, off)[0]

    def literal(addr, n):
        require(data["sh_addr"] <= addr <= data["sh_addr"] + data.data_size - n, "rodata")
        pos = addr - data["sh_addr"] + data["sh_offset"]
        return image[pos:pos+n]

    relative = {q: v for q, kind, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
                if kind == 8}

    def descriptor(units, unit, ix, addr, seen):
        elf, syms, rel = units[unit]
        section = elf.get_section(ix)
        src_layout = struct.unpack_from("<QQ", section.data(), 8)
        require(src_layout == layout(addr), "descriptor layout")
        targets = {}
        for r in rel[ix].iter_relocations():
            k = r["r_offset"]
            require(r["r_info_type"] == 1 and r["r_addend"] == 0, "descriptor field")
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or elf.get_section(symbol["st_shndx"]).name
            q = slots[addr+k]
            require(q in frames or k == 40 and slots[q+24] == slots[addr+32], "descriptor entry")
            targets[k] = dict(symbol=name, address=q)
        require(all((addr+k in slots) == (k in targets) for k in range(0, section.data_size, 8)),
                "descriptor pointers")
        seen.setdefault(addr, dict(layout=src_layout, targets=targets))
        return dict(address=addr, layout=src_layout, entries=len(targets))

    def inspect(units, method, q, seen):
        code, meta, refs, text_idx = method
        body = native(q)
        results = {}
        for r in meta["relocations"]:
            off = r["offset"]
            require(r["addend"] == -4 and r["kind"] in (2, 4, 9) and code[off:off+4] == bytes(4),
                    "unplaced field")
            addr = dest(q, off)
            record = dict(address=addr)
            if off not in refs:
                if r["kind"] == 9:
                    require(relative.get(addr) in frames, "GOT target")
                    record.update(kind="GOT", function=relative[addr])
                elif r["kind"] == 2:
                    require(code[off-3:off] == bytes.fromhex("488d05") and addr in frames, "formatter")
                    record.update(kind="formatter")
                else:
                    require(r["kind"] == 4 and addr in frames, "external callee")
                    record.update(kind="external call")
            else:
                unit, ix, value = refs[off]
                elf, syms, rel = units[unit]
                name = elf.get_section(ix).name
                if name.startswith(".rodata") and ix not in rel:
                    require(r["kind"] == 2 and value == literal(addr, len(value)), "constant "+hex(q)+"+"+str(off))
                    record.update(kind="literal", data=value.hex())
                elif name.startswith(".rodata"):
                    require(r["kind"] == 2 and unit == meta["object"], "local jump table")
                    offsets = []
                    for fix in rel[ix].iter_relocations():
                        require(fix["r_offset"] == 4*len(offsets) and fix["r_info_type"] == 2 and
                                syms.get_symbol(fix["r_info_sym"])["st_shndx"] == text_idx, "arm relocation")
                        offsets.append(fix["r_addend"] - fix["r_offset"])
                    actual = [addr + n - q for n, in struct.iter_unpack("<i", literal(addr, len(value)))]
                    require(actual == offsets and all(0 <= n < len(code) for n in offsets), "arm offsets")
                    record.update(kind="jump table", arms=offsets)
                elif name.startswith(".data.rel.ro.") and "switch.table" in name:
                    entries = []
                    for fix in rel[ix].iter_relocations():
                        require(fix["r_offset"] == 8*len(entries) and fix["r_info_type"] == 1 and
                                fix["r_addend"] == 0, "dispatch slot")
                        target = syms.get_symbol(fix["r_info_sym"])
                        source = unit
                        if not isinstance(target["st_shndx"], int):
                            (source, target), = [(n, s) for n, (_, t, _) in units.items()
                                                 for s in t.get_symbol_by_name(target.name) or []
                                                 if isinstance(s["st_shndx"], int)]
                        pos = slots[addr+fix["r_offset"]]
                        entries.append(descriptor(units, source, target["st_shndx"], pos, seen))
                    require(len(entries) == 7, "HTTP variants")
                    for entry in entries:
                        witness = seen[entry["address"]]["targets"][24]
                        symbol = witness["symbol"]
                        label = symbol.split("$u20$as")[0].rsplit("..", 1)[-1].encode("ascii")
                        q_debug = witness["address"]
                        debug = native(q_debug)
                        at = {25: 14, 293: 35}[len(debug)]
                        size, = struct.unpack_from("<I", debug, at+5)
                        require(debug[at-3:at] == bytes.fromhex("488d35") and debug[at+4] == 0xba
                                and literal(dest(q_debug, at), size) == label, "HTTP variant label")
                        entry.update(label=label.decode("ascii"), debug=q_debug)
                    record.update(kind="HTTP dispatch", entries=entries)
                elif name.startswith(".data.rel.ro."):
                    record.update(kind="descriptor", descriptor=descriptor(units, unit, ix, addr, seen))
                else:
                    require(name.startswith(".text.") and addr in frames, "local function")
                    record.update(kind="local function", compiler_size=len(value), native_size=len(native(addr)))
            for bit in range(32):
                bad = bytearray(body)
                bad[off+bit//8] ^= 1 << (bit%8)
                require(compare(code, bad, meta["relocations"])["relocation_qualified"] and
                        dest(q, off, bad) != addr, "masked change")
            results[off] = record
        return results

    descriptors, tables, kept = {}, [], {}
    for cfg, units, (shape, methods) in trials:
        bases, selected = SITES[cfg]
        for base in bases:
            display = slots[base+40]
            require(layout(base) == layout(display) == shape and slots.get(base) == slots.get(display)
                    and slots[display+24] == slots[base+32], "native table")
            witnesses = {}
            for k, method in methods.items():
                code, meta, refs, _ = method
                q = slots[base+k]
                body = native(q)
                score = compare(code, body, meta["relocations"]) if len(body) == len(code) else None
                witnesses[k] = dict(start=q, source=meta, size=len(body), sha256=digest(body), comparison=score)
                if k == 56:
                    witnesses[k].update(compiler_type_id=refs[6][2][:16].hex(),
                                        target_type_id=literal(dest(q, 6), 16).hex())
                if k not in selected:
                    continue
                require(score and score["relocation_qualified"] and not score["raw_equal"], "selected method")
                if q in kept:
                    require(kept[q]["code"] == code and kept[q]["symbol"] == meta["symbol"], "shared method")
                    kept[q]["tables"].append(base)
                    continue
                observed = inspect(units, method, q, descriptors)
                require(not compare(code, bytes([body[0]^1])+body[1:], meta["relocations"])["relocation_qualified"],
                        "opcode control")
                entry = dict(id=f"node115-diagnostic-tables-{q:x}", start=q, end=frames[q]["end"],
                             fde=frames[q]["fde"], lsda=frames[q]["lsda"], bytes=len(code), code=code,
                             source_body_sha256=digest(code), target_body_sha256=digest(body),
                             dependency="rust-core" if k == 72 else "vendored-crates",
                             roles=[ROLES[k]], receiver=VARIANTS[cfg][3], slot=k, tables=[base],
                             symbol=meta["symbol"], object=meta["object"], relocations=meta["relocations"],
                             comparison=score, destinations=observed)
                if q in rejected:
                    entry.update(previous_rejection=rejected[q])
                kept[q] = entry
            tables.append(dict(base=base, variant=cfg, display=display, layout=shape, methods=witnesses))
            print(cfg, hex(base), "methods", len(methods), "selected", len(selected))
    records, blob = [], bytearray()
    for q, entry in sorted(kept.items()):
        entry["source_offset"] = len(blob)
        blob.extend(entry.pop("code"))
        records.append(entry)
    direct = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    outside = sum(r["comparison"]["equal_non_relocation_bytes"] for r in records)
    require((len(records), len(blob), direct, outside) == (12, 2526, 2175, 2162), "selected windows")
    require(sum("previous_rejection" in r for r in records) == 4, "prior negatives")
    misses = [(m["source"]["bytes"], m["size"]) for t in tables for m in t["methods"].values()
              if not (m["comparison"] or {}).get("relocation_qualified")]
    require(misses == [(65, 74), (65, 74), (68, 166)], "sibling controls")
    require(all(t["methods"][56]["compiler_type_id"] != t["methods"][56]["target_type_id"]
                for t in tables), "TypeId controls")
    observed = [a for r in records for a in r["destinations"].values()]
    arrays = [d["entries"] for d in observed if d["kind"] == "HTTP dispatch"]
    require(len(arrays) == 4 and all(a == arrays[0] for a in arrays), "shared HTTP entries")
    require(len({d["address"] for d in observed if d["kind"] == "GOT"}) == 2, "shared formatters")
    print("FDEs", len(records), "bytes", len(blob), "raw", direct, "nonfield", outside,
          "prior controls", sum("previous_rejection" in r for r in records))
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, tables=tables,
                  descriptors=descriptors, prior_rejections_sha256=REJECTED)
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
