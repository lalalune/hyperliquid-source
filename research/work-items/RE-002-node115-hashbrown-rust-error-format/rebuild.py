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
HARNESS = "RE-002-node115-thinlto-std-vendor-census"
INPUTS = {
    "sv2/Cargo.toml": "2dbe2d279e78085cf25e29d563b09d35fcad73de29025ff0405d95ca81e4cfbb",
    "sv2/Cargo.lock": "cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc",
    "sv2/src/main.rs": "7ce2b0d31785c14a53242e6f8f28c08fe56ee53e217bc0c241e0cc4855477dd3",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
VARIANTS = {"0.30.0": "564dbdbae6c0a202", "0.29.0": "dbbd7294258d81a4", "0.31.1": "3ad492dad4fed238"}
ROLES = {32: "Display::fmt", 48: "Error::source", 72: "Error::cause"}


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
            "513c8b8c886e6b75b3acc865a4f1cf9c8c791bce5f43725fd8c7621af4665872", "probe")
    deps = target / "x86_64-unknown-linux-gnu/release/deps"
    objects = json.loads((PACKET / "objects.json").read_bytes())
    for semver, variant in VARIANTS.items():
        info = (deps / f"secp256k1-{variant}.d").read_bytes()
        require(f"secp256k1-{semver}/src/lib.rs".encode() in info, "release source")
        with TemporaryDirectory() as out:
            args = tool + [
                "--crate-name", "error_probe", "--edition", "2021", "--target", "x86_64-unknown-linux-gnu",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                "-C", "codegen-units=16", "-C", "save-temps", "--out-dir", out,
                "-L", f"dependency={deps}", "-L", f"dependency={target}/release/deps",
                "--extern", f"secp256k1={deps}/libsecp256k1-{variant}.rlib", "probe.rs",
            ]
            subprocess.run(args, cwd=PACKET, check=True)
            units = {name: compiler(Path(out) / name, pin) for name, pin in objects[variant].items()}
            yield semver, read(units)


def read(units):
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
                if isinstance(addr, int):
                    refs[offset] = (addr, elf.get_section(addr).data()[reference["st_value"]:])
        meta = dict(symbol=name, object=owner, bytes=len(code), sha256=digest(code), relocations=fields)
        return code, meta, refs, ix

    def table(owner, ix):
        elf, _, _ = units[owner]
        sec = elf.get_section(ix)
        refs = slots(owner, ix)
        require(sec.data_size == 88 and refs.keys() == set(range(24, 88, 8)), "Error table")
        display = refs.pop(40)[1]
        alt = elf.get_section(display)
        require(alt.data_size == 32 and alt.data()[0:24] == sec.data()[0:24] and
                slots(owner, display) == {24: refs[32]}, "Display table")
        layout = struct.unpack_from("<QQ", sec.data(), 8)
        return layout, {k: method(owner, key) for k, (key, _) in refs.items()}

    owner, = [n for n in units if n.startswith("error_probe.error_") and "-cgu.0." in n]
    elf, _, rel = units[owner]
    ix, = [i for i in rel if elf.get_section(i).data_size == 88
           and elf.get_section(i).name.startswith(".data.rel.ro.")
           and "secp256k1..Error" in slots(owner, i)[24][0]]
    shape, methods = table(owner, ix)
    require(shape == (8, 4), "outer layout")
    inner = []
    for k in (48, 72):
        code, meta, refs, _ = methods[k]
        require(set(refs) == {16} and len(code) == 21 and len(meta["relocations"]) == 1, "source or cause")
        shape, child = table(meta["object"], refs[16][0])
        require(shape == (4, 4) and "InvalidParityValue" in child[24][1]["symbol"], "inner receiver")
        require(child[24][2][35][1] == b"InvalidParityValue", "inner label")
        inner.append(child)
    require(methods[48][0] == methods[72][0] and
            all(inner[0][k][0] == inner[1][k][0] for k in inner[0]), "paired child")
    code, meta, refs, text = methods[32]
    require(len(code) == 318 and len(meta["relocations"]) == 13 and len(refs) == 13, "diagnostics")
    ix, data = refs[5]
    elf, sym, rel = units[meta["object"]]
    jumps = []
    for r in rel[ix].iter_relocations():
        require(r["r_offset"] == len(jumps)*4 and r["r_info_type"] == 2 and
                sym.get_symbol(r["r_info_sym"])["st_shndx"] == text, "jump relocation")
        jumps.append(r["r_addend"] - r["r_offset"])
    require(data == bytes(48) and sorted(jumps) == list(range(18, 318, 25)), "twelve arms")
    for k in ROLES:
        for r in methods[k][1]["relocations"]:
            require(r["kind"] == 2 and r["addend"] == -4 and
                    methods[k][0][r["offset"]:r["offset"]+4] == bytes(4), "unplaced PC32")
    return methods, inner, jumps


def analyze(args):
    prior = args.prior / PRIOR
    root = PACKET.parent / HARNESS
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

    def observe(base, shape, methods):
        display = slots[base+40]
        require(layout(base) == layout(display) == shape and
                base not in slots and display not in slots and slots[display+24] == slots[base+32],
                "paired Error and Display")
        rows = {}
        for k, (code, source, refs, _) in methods.items():
            q = slots[base+k]
            target = native(q)
            score = compare(code, target, source["relocations"])
            require(score["relocation_qualified"], "method "+hex(q))
            rows[k] = dict(start=q, target_sha256=digest(target), source=source, comparison=score)
            if k == 56:
                left = refs[6][1][:16]
                right = literal(dest(q, 6), 16)
                require(len(left) == 16 and left != right, "distinct TypeId")
                rows[k].update(compiler_type_id=left.hex(), target_type_id=right.hex())
            if k == 64:
                require(refs[3][1][:40] == literal(dest(q, 3), 40), "default description")
            if k == 24 and shape == (4, 4):
                require(refs[35][1] == literal(dest(q, 35), 18), "child label")
        return dict(address=base, display=display, layout=shape, methods=rows)

    for version, addr in (("0.30.0", 0x430dda), ("0.29.0", 0x44f9f7)):
        path = f"z_vendor/secp256k1-{version}/src/context.rs".encode() + b"\0"
        require(literal(addr, len(path)) == path, "embedded version path")
    base = 0x63f9510
    child = 0x63f8ee0
    scans = []
    finals = {}
    for version, (methods, inner, jumps) in trials:
        outer = observe(base, (8, 4), methods)
        inner_tables = [observe(child, (4, 4), t) for t in inner]
        q = slots[base+32]
        target_table = dest(q, 5)
        rel = struct.unpack("<12i", literal(target_table, 48))
        require(jumps == [target_table + t - q for t in rel], "switch order")
        code, meta, refs, _ = methods[32]
        labels = []
        for tag, start in enumerate(jumps):
            off = start + 14
            label = refs[off][1]
            n, = struct.unpack_from("<I", code, off + 5)
            a = dest(q, off)
            require(code[off+4] == 0xba and len(label) == n and label == literal(a, n), "display arm")
            require(literal(a+1, n) != label, "shifted string")
            labels.append(dict(tag=tag, offset=start, field=off, address=a, label=label.decode("ascii")))
        for k in (48, 72):
            require(dest(slots[base+k], 16) == child, "shared child table")
        scans.append(dict(version=version, outer=outer, child_tables=inner_tables,
                          jump_table=target_table, cases=labels))
        for k in ROLES:
            payload = methods[k][0]
            require(finals.setdefault(k, payload) == payload, "version disagreement")
        print(version, "methods", len(methods), "arms", len(labels), "child", hex(child),
              "TypeId differences", 3)

    records, blob = [], bytearray()
    outer = scans[0]["outer"]
    for k in sorted(ROLES, key=lambda index: slots[base+index]):
        q = slots[base+k]
        row = outer["methods"][k]
        source = row["source"]
        code = finals[k]
        fields = source["relocations"]
        target = native(q)
        for r in fields:
            off = r["offset"]
            for bit in range(32):
                bad = bytearray(target)
                bad[off+bit//8] ^= 1 << (bit%8)
                require(compare(code, bad, fields)["relocation_qualified"] and
                        dest(q, off, bad) != dest(q, off), "masked destination control")
        require(not compare(code, bytes([target[0] ^ 1])+target[1:], fields)["relocation_qualified"],
                "opcode control")
        require(len(target) == len(code) and digest(target) != digest(code), "qualified only")
        entry = dict(id=f"node115-rust-error-format-{q:x}", start=q, end=frames[q]["end"],
                     fde=frames[q]["fde"], lsda=frames[q]["lsda"], bytes=len(code), source_offset=len(blob),
                     source_body_sha256=digest(code), target_body_sha256=digest(target),
                     dependency="rust-core" if k == 72 else "vendored-crates", roles=[ROLES[k]],
                     slot=k, symbol=source["symbol"], object=source["object"], relocations=fields,
                     comparison=row["comparison"])
        if q in rejected:
            entry.update(previous_rejection=rejected[q])
        records.append(entry)
        blob.extend(code)
    direct = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    outside = sum(r["comparison"]["equal_non_relocation_bytes"] for r in records)
    require((len(records), len(blob), direct, outside) == (3, 360, 300, 300), "coverage")
    print("FDEs", len(records), "bytes", len(blob), "raw", direct, "nonfield", outside,
          "prior controls", sum("previous_rejection" in r for r in records))
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, trials=scans,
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
