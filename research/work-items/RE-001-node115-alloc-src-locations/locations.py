"""Compare the alloc/src panic Location records of node #115 with records rustc 1.95.0 emits for the same file, line and column.

  locations.py --scan          list every .data.rel.ro Location record of #115 that names a sysroot alloc/src file and
                               that no other data window registers (target.json)
  locations.py --build DIR     write a probe crate DIR/library/alloc/src with track_caller calls at those lines and
                               columns and compile it with rustc 1.95.0, remapping DIR to the /rustc/<commit> prefix
  locations.py --objects DIR   collect the probe Location sections (probe.bin, records.json)
  locations.py --verify        compare every #115 record with its probe record
  locations.py --register      write the data-window shard and pin the evidence
"""
import argparse
import glob
import hashlib
import io
import json
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-001-node115-alloc-src-locations"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-rust-alloc-src-locations.json"
COMMIT = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
PREFIX = COMMIT + "/library/alloc/src/"
CALL = "c()"
Q = chr(39)
NL = chr(10)
HELPER = chr(35) + "[track_caller] fn c() -> &" + Q + "static core::panic::Location<" + Q + "static> { core::panic::Location::caller() }"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if digest(self.data) != SHA:
            raise ValueError("target digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = list(self.elf.iter_sections())
        self.relative = {r["r_offset"]: r["r_addend"] for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}

    def read(self, va, size):
        for s in self.sections:
            a = s["sh_addr"]
            if a and a <= va < a + s["sh_size"] and s["sh_type"] != "SHT_NOBITS":
                o = s["sh_offset"] + va - a
                return self.data[o:o + size]
        raise ValueError("unmapped " + hex(va))

    def section(self, name):
        s = self.elf.get_section_by_name(name)
        return s["sh_addr"], s["sh_addr"] + s["sh_size"]


def registered():
    found = {}
    for f in sorted(glob.glob(str(ROOT / "research/data-windows/*.json"))):
        if Path(f).name == Path(SHARD).name:
            continue
        doc = json.loads(Path(f).read_text())
        for key in ("windows", "data_windows"):
            for w in doc.get(key, []):
                a = w.get("address", w.get("start"))
                if isinstance(a, str):
                    a = int(a, 16)
                if isinstance(a, int):
                    found[a] = (w.get("id"), Path(f).name)
    return found


def scan():
    node = Node()
    lo, hi = node.section(".data.rel.ro")
    reg = registered()
    rows, already = [], []
    for slot, name in sorted(node.relative.items()):
        if not lo <= slot < hi or slot + 8 in node.relative:
            continue
        length, line, column = struct.unpack("<QII", node.read(slot + 8, 16))
        if not (8 < length < 300 and 0 < line < 100000 and 0 < column < 500):
            continue
        text = node.read(name, length)
        if not (text.startswith(PREFIX.encode()) and text.endswith(b".rs")):
            continue
        row = dict(address=hex(slot), file=text.decode(), line=line, column=column, name_address=hex(name),
                   target_body_sha256=digest(node.read(slot, 24)))
        if slot in reg:
            already.append(dict(row, registered_as=reg[slot][0], shard=reg[slot][1]))
        else:
            rows.append(row)
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, records=rows, already_registered=already),
                                                   indent=1, sort_keys=True) + NL)
    for r in rows:
        print(r["address"], r["file"][len(PREFIX):], r["line"], r["column"])
    for r in already:
        print(r["address"], "already registered as", r["registered_as"], r["shard"])
    print(len(rows) + len(already), "Location records name", PREFIX + "*.rs;", len(already), "already registered,",
          len(rows), "new")


def source(rows):
    files = {}
    for r in rows:
        files.setdefault(r["file"][len(PREFIX):], set()).add((r["line"], r["column"]))
    out = {}
    for path, places in files.items():
        lines = {1: chr(35) + f"[inline(never)] pub fn all() -> [&{Q}static core::panic::Location<{Q}static>; {len(places)}] {{ ["}
        for line, column in sorted(places):
            text = lines.get(line, "")
            if line == 1 or column - 1 < len(text):
                raise ValueError(f"no room for {path}:{line}:{column}")
            lines[line] = text + " " * (column - 1 - len(text)) + CALL + ","
        last = max(lines) + 1
        lines[last] = "] }"
        lines[last + 1] = HELPER
        last += 1
        out[path] = "".join(lines.get(i, "") + NL for i in range(1, last + 1))
    return out


def build(directory):
    rows = json.loads((HERE / "target.json").read_text())["records"]
    files = source(rows)
    src = directory / "library/alloc/src"
    src.mkdir(parents=True, exist_ok=False)
    lib = []
    for i, path in enumerate(sorted(files)):
        (src / path).parent.mkdir(parents=True, exist_ok=True)
        (src / path).write_text(files[path])
        lib.append(chr(35) + "[path = \"" + path + "\"] pub mod m" + str(i) + ";")
    (src / "lib.rs").write_text(NL.join(lib) + NL)
    subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "--crate-type", "lib", "--crate-name", "probe",
                    "-C", "opt-level=3", "-C", "codegen-units=1", "--emit", "obj",
                    "--remap-path-prefix", str(directory) + "=" + COMMIT,
                    str(src / "lib.rs"), "-o", str(directory / "probe.o")], check=True)


def probe_records(directory):
    found = {}
    elf = ELFFile(io.BytesIO((directory / "probe.o").read_bytes()))
    symtab = elf.get_section_by_name(".symtab")
    for rela in elf.iter_sections():
        if rela["sh_type"] != "SHT_RELA":
            continue
        target = elf.get_section(rela["sh_info"])
        if not target.name.startswith(".data.rel.ro") or target["sh_size"] != 24:
            continue
        relocs = list(rela.iter_relocations())
        if len(relocs) != 1 or relocs[0]["r_offset"] != 0 or relocs[0]["r_info_type"] != 1:
            continue
        sym = symtab.get_symbol(relocs[0]["r_info_sym"])
        name = elf.get_section(sym["st_shndx"]).data()[sym["st_value"] + relocs[0]["r_addend"]:]
        body = target.data()
        length, line, column = struct.unpack("<QII", body[8:24])
        found[(name[:length].decode(), line, column)] = body
    return found


def objects(directory):
    target = json.loads((HERE / "target.json").read_text())["records"]
    found = probe_records(directory)
    blob, rows, keys = b"", [], {}
    for key in sorted(found):
        keys[key] = len(blob)
        blob += found[key]
    for r in target:
        key = (r["file"], r["line"], r["column"])
        if key not in found:
            raise ValueError("probe lacks " + repr(key))
        rows.append(dict(r, source_offset=keys[key], source_body_sha256=digest(found[key]),
                         relocations=[dict(offset=0, width=8, kind=8, addend=int(r["name_address"], 16))]))
    (HERE / "probe.bin").write_bytes(blob)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob),
                                                       probe_records=len(found), records=rows), indent=1, sort_keys=True) + NL)
    print("probe Location sections", len(found), "for", len(rows), "#115 records")


def verify():
    node = Node()
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "probe.bin").read_bytes()
    if digest(blob) != doc["probe_sha256"]:
        raise ValueError("probe.bin digest")
    equal = 0
    for r in doc["records"]:
        va, name = int(r["address"], 16), int(r["name_address"], 16)
        body, target = blob[r["source_offset"]:r["source_offset"] + 24], node.read(va, 24)
        if node.relative.get(va) != name or node.relative.get(va + 8) is not None or node.relative.get(va + 16) is not None:
            raise ValueError("slot " + r["address"])
        if node.read(name, len(r["file"])) != r["file"].encode():
            raise ValueError("name " + r["address"])
        if body[:8] != bytes(8) or target[:8] != bytes(8) or digest(target) != r["target_body_sha256"]:
            raise ValueError("record " + r["address"])
        equal += body == target
        print(r["address"], 24, "B raw_equal", body == target, r["file"][len(PREFIX):], r["line"], r["column"])
    print(equal, "of", len(doc["records"]), "records raw-equal,", 24 * len(doc["records"]), "B")
    return equal == len(doc["records"])


def register():
    doc = json.loads((HERE / "records.json").read_text())
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        windows.append(dict(
            id=f"node115-alloc-location-{va:x}", target="node115", component="foundation", dependency="rust-alloc",
            label="panic Location alloc/src/%s:%d:%d (%#x)" % (r["file"][len(PREFIX):], r["line"], r["column"], va),
            section=".data.rel.ro", address=va, size=24, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=24,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 probe: a track_caller helper called at the same remapped alloc/src path, line and column; name addend from #115 .rela.dyn",
            boundary_basis="24-byte Location object (RELATIVE word to a sysroot alloc/src name, length, line, column); the probe emits it as a complete input section",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":"), sort_keys=True) + NL)
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("probe.bin", "records.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print("registered", len(windows), "data windows", 24 * len(windows), "B")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scan", action="store_true")
    mode.add_argument("--build", type=Path)
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if args.scan:
        return scan()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        return objects(args.objects.resolve())
    if args.register:
        return register()
    raise SystemExit(0 if verify() else 1)


if __name__ == "__main__":
    main()
