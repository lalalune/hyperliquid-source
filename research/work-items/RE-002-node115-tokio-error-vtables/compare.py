"""Compare unmodified rustc sections and a local executable to node #115 error and panic vtables."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import re
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(body):
    return sha256(body).hexdigest()


def get(path, expected):
    content = path.read_bytes()
    assert digest(content) == expected, path
    return content


# Table anchor, offset of that method, target tables, measured slots.
FAMILIES = {
    "Hyper": ("ConnectError$u20$as$u20$core..error..Error$GT$6source", 6,
              (0x63f90d8, 0x640e5d0, 0x644ea50), {6: "source", 7: "type_id", 9: "cause", 10: "provide"}),
    "StaticStrPayload": ("16StaticStrPayloadNtNtCsgEmfK2I1SDS_4core5panic12PanicPayload6as_str",
                         6, (0x64c3188,), {5: "get", 6: "as_str"}),
    "RewrapBox": ("9RewrapBoxNtNtCsgEmfK2I1SDS_4core5panic12PanicPayload3get",
                  5, (0x64c3928,), {3: "Display", 5: "get"}),
    "Axum": ("axum_core..error..Error$u20$as$u20$core..error..Error$GT$6source", 6,
             (0x644e708,), {6: "source", 7: "type_id", 9: "cause"}),
}
ERROR = (0, 3, 4, 6, 7, 8, 9, 10)
PAYLOAD = (0, 3, 4, 5, 6)


def build(args):
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    source = args.input_root/"research/work-items/RE-002-i3929-h2-tracing-log-census/harness"
    for rel, expected in {
            "Cargo.toml": "c0cce46963dfa263f96e76df8c0df3fd5b6a6bdb9b822a259c3b17f313fb7ad0",
            "src/lib.rs": "f1c3974acc6482c328c437d76c1a0a670ed078350c8740529b232ab99bcb45f0",
            "src/main.rs": "b5103f23f5dd9c347ba24d9935ab2e591312cbc5ac09e350eb834707bcccffe7"}.items():
        get(source/rel, expected)
    lock = get(HERE/"h2.lock", "87069612078792fd588fd3622f99ff4d93dfc7a280cba478a9a52ce5691d169d")
    for root, probe in [(args.h2_dir, source), (args.axum_dir, HERE/"harness")]:
        assert not root.exists()
        harness = root/"src"
        shutil.copytree(probe, harness)
        if root == args.h2_dir:
            (harness/"Cargo.lock").write_bytes(lock)
        env = dict(os.environ, CARGO_TARGET_DIR=str(root), RUSTFLAGS="-C save-temps")
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j3"],
                       cwd=harness, env=env, check=True)


def objects(paths, classify):
    """Use symbols and the object's own RELA sections. Keep one record for each emitted copy."""
    rows = []
    for obj in sorted(paths):
        raw = obj.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        table = elf.get_section_by_name(".symtab")
        sections = list(elf.iter_sections())
        by_index = {s["sh_info"]: s for s in sections if s["sh_type"] == "SHT_RELA"}
        for symbol in table.iter_symbols():
            family = classify(symbol.name)
            if family is None or symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                continue
            index = symbol["st_shndx"]
            section = sections[index]
            code = section.data()
            assert section.name.startswith(".text.") and symbol["st_value"] == 0
            assert symbol["st_size"] == len(code)
            relocs = by_index.get(index)
            assert relocs is None or sections[relocs["sh_link"]].name == ".symtab"
            fields = []
            for rel in (relocs.iter_relocations() if relocs is not None else []):
                target = table.get_symbol(rel["r_info_sym"])
                name = target.name or sections[target["st_shndx"]].name
                offset = rel["r_offset"]
                assert code[offset:offset+4] == bytes(4)
                assert rel["r_info_type"] in (2, 4, 9, 41, 42)
                fields.append(dict(offset=offset, width=4, kind=rel["r_info_type"],
                                   addend=rel["r_addend"], symbol=name))
            desc = dict(family=family, symbol=symbol.name, object=obj.name,
                        object_sha256=digest(raw), section=section.name, relocations=fields)
            rows.append((desc, code))
    return rows


def bare(fields):
    return [{k: f[k] for k in ("offset", "width", "kind", "addend")} for f in fields]


def negative_controls(code, target, fields):
    excluded = {j for f in fields for j in range(f["offset"], f["offset"]+4)}
    assert len(excluded) == 4*len(fields)
    for i in range(len(code)):
        if i not in excluded:
            changed = bytearray(code)
            changed[i] ^= 1
            assert not compare(changed, target, fields)["relocation_qualified"]
    for i in range(len(fields)):
        assert not compare(code, target, fields[:i]+fields[i+1:])["relocation_qualified"]


def observations(text, address, ro, labels):
    """Check RIP-relative literal uses independently. No target operand enters any local body."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ops = {op.address-address: op for op in md.disasm(text, address)}
    data = ro.data()
    out = []
    for key, expected in labels.items():
        op = ops[key]
        assert op.mnemonic == "lea" and op.operands[1].mem.base == capstone.x86.X86_REG_RIP
        literal = op.address+op.size+op.operands[1].mem.disp
        index = literal-ro["sh_addr"]
        assert 0 <= index <= len(data)-len(expected)
        assert data[index:index+len(expected)] == expected
        out.append(dict(instruction_offset=key, address=literal, value=expected.decode("ascii")))
    return out


def frame_index(path):
    frames = {}
    pattern = re.compile(rb" FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", path], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            parsed = pattern.search(line)
            if parsed:
                u, end = (int(x, 16) for x in parsed.groups())
                assert u not in frames
                frames[u] = end
        assert proc.wait() == 0
    return frames


class Image:
    def __init__(self, path, expected=None):
        raw = get(path, expected) if expected else path.read_bytes()
        self.sha = digest(raw)
        elf = ELFFile(io.BytesIO(raw))
        self.raw = raw
        self.rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                    if r["r_info_type"] == 8}
        self.text, self.ro, self.dr = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro")]
        self.names = {}
        self.frames = {}
        if expected:
            self.frames = frame_index(path)
        else:
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"]:
                    u = symbol["st_value"]
                    end = u+symbol["st_size"]
                    assert self.frames.setdefault(u, end) == end
                    self.names.setdefault(u, []).append(symbol.name)

    def read(self, section, u, n):
        assert section["sh_addr"] <= u < u+n <= section["sh_addr"]+section["sh_size"]
        start = u-section["sh_addr"]+section["sh_offset"]
        return self.raw[start:start+n]

    def body(self, u):
        return self.read(self.text, u, self.frames[u]-u)

    def table(self, base, family):
        error = family in ("Hyper", "Axum")
        slots = ERROR if error else PAYLOAD
        width = 32 if family == "Hyper" else 16
        assert struct.unpack("<QQ", self.read(self.dr, base+8, 16)) == (width, 8)
        values = {}
        for slot in slots:
            if slot == 0 and family == "StaticStrPayload":
                assert self.read(self.dr, base, 8) == bytes(8) and base not in self.rel
                continue
            u = self.rel[base+8*slot]
            assert u in self.frames
            values[slot] = u
        if error:
            other = self.rel[base+40]
            assert self.rel[other] == values[0] and self.rel[other+24] == values[4]
            assert self.read(self.dr, other+8, 16) == self.read(self.dr, base+8, 16)
        return values

    def type_data(self, u):
        ins = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        ins.detail = True
        op, = [x for x in ins.disasm(self.body(u), u)
               if x.mnemonic.startswith("mov") and x.operands[-1].type == capstone.CS_OP_MEM
               and x.operands[-1].mem.base == capstone.x86.X86_REG_RIP]
        address = op.address+op.size+op.operands[-1].mem.disp
        return self.read(self.ro, address, 16)


def analyze(directory, name, families):
    release = directory/"release"
    exe = Image(release/name)
    selected = {}
    aliases = set()
    for family in families:
        key, pos, _, _ = FAMILIES[family]
        anchors = {u for u, names in exe.names.items() if any(key in sym for sym in names)}
        base, = [p-pos*8 for p, u in exe.rel.items() if u in anchors]
        methods = exe.table(base, family)
        selected[family] = base, methods
        for u in methods.values():
            aliases.update(exe.names[u])
    names = {key.encode() for key in aliases}
    paths = [p for p in sorted((release/"deps").glob(name+"-*.rcgu.o"))
             if (raw := p.read_bytes())[:4] == b"\x7fELF" and any(n in raw for n in names)]
    candidates = objects(paths, lambda s: "method" if s in aliases else None)
    output = {}
    for family, (base, table) in selected.items():
        methods = {}
        for slot, u in table.items():
            group = [(d, c) for d, c in candidates if d["symbol"] in exe.names[u]]
            assert group, (family, slot)
            record, code = group[0]
            fields = record["relocations"]
            assert all(c == code and bare(d["relocations"]) == bare(fields) for d, c in group)
            linked = exe.body(u)
            assert len(linked) == len(code)
            assert compare(code, linked, fields)["relocation_qualified"]
            methods[slot] = dict(record, aliases=sorted(exe.names[u]), local=u, code=code, linked=linked)
        print(family, "local vtable", hex(base), "checked methods", len(methods), "executable", exe.sha)
        output[family] = (exe, base, methods)
    return output


def collect(args):
    families = analyze(args.h2_dir, "hl_h2_probe", ("Hyper", "StaticStrPayload", "RewrapBox"))
    families.update(analyze(args.axum_dir, "hl_boxerror_probe", ("Axum",)))
    target = Image(ROOT/"artifacts/node/115/hl-node", TARGET)
    records, tables, packed = [], [], bytearray()
    offsets = {}
    for family, (exe, local_table, methods) in families.items():
        _, _, sites, chosen = FAMILIES[family]
        for base in sites:
            values = target.table(base, family)
            assert values.keys() == methods.keys()
            proof = dict(family=family, target_table=base, local_table=local_table, executable_sha256=exe.sha,
                         neighbors=[])
            if family in ("Hyper", "Axum"):
                orig = target.type_data(values[7])
                local_type = exe.type_data(methods[7]["local"])
                proof.update(target_type_sha256=digest(orig), local_type_sha256=digest(local_type),
                             equal_type_data=orig == local_type)
                assert orig != local_type
                proof["labels"] = observations(target.body(values[3]), values[3], target.ro,
                             {20: b"Error", 49: b"inner"} if family == "Axum" else {29: b"ConnectError"})
            for k, u in values.items():
                d = methods[k]
                code, linked, fields = d["code"], d["linked"], d["relocations"]
                native = target.body(u)
                identity = {key: val for key, val in d.items() if key not in ("code", "linked", "family")}
                row = dict(**identity, slot=k, start=u, end=target.frames[u], length=len(code),
                           source_body_sha256=digest(code), target_body_sha256=digest(native),
                           local_body_sha256=digest(linked))
                if len(code) != len(native):
                    assert (family, k, len(code), len(native)) == ("Axum", 0, 100, 131)
                    row["control"] = "different extent"
                    proof["neighbors"].append(row)
                    continue
                result = compare(code, native, fields)
                local = compare(linked, native, fields)
                assert result["relocation_qualified"] and local["relocation_qualified"]
                row.update(comparison=result, local_comparison=local)
                if k not in chosen:
                    proof["neighbors"].append(row)
                    continue
                assert result["raw_equal"] == local["raw_equal"] == (not fields)
                negative_controls(code, native, fields)
                assert target.rel[base+8*k] == u
                assert target.rel.get(base+8*(k+1)) != u
                if d["symbol"] not in offsets:
                    offsets[d["symbol"]] = len(packed)
                    packed.extend(code)
                row.update(id=f"node115-tokio-vtable-{u:x}", family=family, role=chosen[k],
                           target_table=base, source_offset=offsets[d["symbol"]])
                records.append(row)
                print(hex(u), family, chosen[k], result["raw_equal_bytes"], "of", len(native),
                      "local", local["raw_equal_bytes"], "fields", len(fields))
            tables.append(proof)
    total = sum(r["length"] for r in records)
    exact = [r for r in records if r["comparison"]["raw_equal"]]
    raw = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    rels = sum(len(r["relocations"]) for r in records)
    print(len(records), "functions", total, "bytes", raw, "matching compiler bytes")
    print(len(exact), "raw-equal functions", sum(r["length"] for r in exact), "raw-equal bytes")
    print("Controls", total-4*rels, "non-relocation flips", rels, "omitted fields", len(records), "wrong slots")
    return {"bodies.bin": bytes(packed), "records.json": dict(target_sha256=TARGET,
            bodies_sha256=digest(packed), records=records, tables=tables)}


# Original local output stays pinned. Different link layouts are rechecked
# against their own object sections in analyze() before this comparison.
BUILD_SPECIFIC = {"executable_sha256", "local_table", "local", "object_sha256",
                       "local_body_sha256", "local_comparison", "local_type_sha256"}
RECORD_SHA = "57308b1bebc83690fe09861a12671222de749c902bd186fc440b37a797efe8fc"


def stable(value):
    if isinstance(value, list):
        return [stable(x) for x in value]
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k not in BUILD_SPECIFIC}
    return value


def check_output(name, output, strict):
    if name != "records.json":
        assert (HERE/name).read_bytes() == output, name
        return
    original = get(HERE/name, RECORD_SHA)
    if strict:
        assert original == output, name
    else:
        assert stable(json.loads(original)) == stable(json.loads(output)), name
        if original != output:
            print("Local build metadata differs. Compiler sections and target comparisons are identical.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--h2-dir", required=True, type=Path)
    parser.add_argument("--input-root", default=ROOT, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--axum-dir", required=True, type=Path)
    parser.add_argument("--strict-local", action="store_true", help="Require identical local provenance as well")
    args = parser.parse_args()
    args.h2_dir = args.h2_dir.resolve()
    args.axum_dir = args.axum_dir.resolve()
    if args.build:
        build(args)
    for name, output in collect(args).items():
        if not isinstance(output, bytes):
            output = (json.dumps(output, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(output)
        else:
            check_output(name, output, args.strict_local)
        print(digest(output), name)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python -O")
    main()
