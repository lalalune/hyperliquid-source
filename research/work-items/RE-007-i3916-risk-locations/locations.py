"""Compare the l1/src/clearinghouse/** and l1/src/spot_clearinghouse/** panic Location records (risk) of node #115 with records rustc emits for the same file, line and column.

Static analysis only: the captured binary is read as data and never run.

  locations.py --scan          list every .data.rel.ro Location record of #115 that names an l1/src/clearinghouse/ or l1/src/spot_clearinghouse/ file and no registered data window covers yet (target.json)
  locations.py --build DIR     write a probe workspace with l1/src/(clearinghouse|spot_clearinghouse)/**/<file>.rs at those lines and columns, build it
  locations.py --objects DIR   read the probe Location sections, write probe.bin and records.json
  locations.py --verify        recheck records.json and probe.bin against #115
  locations.py --register      register one data window per #115 record

A Location is 24 bytes: a pointer to the file name (one R_X86_64_RELATIVE word in #115, an R_X86_64_64
relocation in the probe object), the name length, the line and the column (u32 each).
"""
import argparse, hashlib, io, json, os, struct, subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-007-i3916-risk-locations"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/fp-risk-locations.json"
PREFIXES = (b"l1/src/clearinghouse/", b"l1/src/spot_clearinghouse/")
CALL = "c()"  # a track_caller helper: the record holds the line and column of this call
Q = chr(39)
NL = chr(10)
HELPER = chr(35) + "[track_caller] pub(crate) fn c() -> &" + Q + "static core::panic::Location<" + Q + "static> { core::panic::Location::caller() }" + NL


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
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text(encoding="utf-8"))
    out = [(w["address"], w["address"] + w["size"], w["id"]) for w in reg["data_windows"]]
    for shard in reg["shards"]:
        if shard == SHARD:
            continue
        doc = json.loads((ROOT / shard).read_text(encoding="utf-8"))
        out += [(w["address"], w["address"] + w["size"], w["id"]) for w in doc.get("data_windows", [])]
    return out


def scan():
    node = Node()
    lo, hi = node.section(".data.rel.ro")
    covered = registered()
    rows, skipped = [], []
    for slot, name in sorted(node.relative.items()):
        if not lo <= slot < hi or slot + 8 in node.relative:
            continue
        length, line, column = struct.unpack("<QII", node.read(slot + 8, 16))
        if not (8 < length < 200 and 0 < line < 100000 and 0 < column < 500):
            continue
        text = node.read(name, length)
        if text.startswith(PREFIXES) and text.endswith(b".rs") and any(a <= slot < b for a, b, _ in covered):
            skipped.append((slot, [i for a, b, i in covered if a <= slot < b]))
            continue
        if text.startswith(PREFIXES) and text.endswith(b".rs"):
            rows.append(dict(address=hex(slot), file=text.decode(), line=line, column=column, name_address=hex(name),
                             target_body_sha256=digest(node.read(slot, 24))))
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, records=rows), indent=1) + NL, encoding="utf-8")
    for r in rows:
        print(r["address"], r["file"], r["line"], r["column"])
    for slot, ids in skipped:
        print(hex(slot), "already registered", ",".join(ids))
    print(len(skipped), "matching records already registered by other packets")
    print(len(rows), "Location records name l1/src/clearinghouse/ or l1/src/spot_clearinghouse/ files and are not yet registered")


def source(rows):
    files = {}
    for r in rows:
        files.setdefault(r["file"], set()).add((r["line"], r["column"]))
    out = {}
    for path, places in files.items():
        lines = {1: "use crate::c; " + chr(35) + f"[inline(never)] pub fn all() -> [&{Q}static core::panic::Location<{Q}static>; {len(places)}] {{ ["}
        for line, column in sorted(places):
            text = lines.get(line, "")
            if line == 1 or column - 1 < len(text):
                raise ValueError(f"no room for {path}:{line}:{column}")
            lines[line] = text + " " * (column - 1 - len(text)) + CALL + ","
        last = max(lines) + 1
        lines[last] = "] }"
        out[path] = "".join(lines.get(i, "") + NL for i in range(1, last + 1))
    return out


def build(directory):
    rows = json.loads((HERE / "target.json").read_text(encoding="utf-8"))["records"]
    files = source(rows)
    (directory / "l1/src").mkdir(parents=True, exist_ok=False)
    (directory / "Cargo.toml").write_text(NL.join(["[workspace]", "members = [\"l1\"]", "resolver = \"2\"", ""]), encoding="utf-8")
    (directory / "l1/Cargo.toml").write_text(NL.join(["[package]", "name = \"l1\"", "version = \"0.1.0\"",
                                                      "edition = \"2021\"", ""]), encoding="utf-8")
    paths = sorted(files)
    (directory / "l1/src/lib.rs").write_text(HELPER + "".join(chr(35) + "[path = \"%s\"] pub mod m%d;" % (p[len("l1/src/"):], i) + NL
                                                     for i, p in enumerate(paths)), encoding="utf-8")
    for path, text in files.items():
        (directory / path).parent.mkdir(parents=True, exist_ok=True)
        (directory / path).write_text(text, encoding="utf-8")
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"], cwd=directory, env=env, check=True)


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob("target/release/deps/l1-*.rcgu.o")):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(data))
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
    target = json.loads((HERE / "target.json").read_text(encoding="utf-8"))["records"]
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
                                                       probe_records=len(found), records=rows), indent=1) + NL, encoding="utf-8")
    print("probe Location sections", len(found), "for", len(rows), "#115 records")


def verify():
    node = Node()
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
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
        print(r["address"], 24, "B raw_equal", body == target, r["file"], r["line"], r["column"])
    print(equal, "of", len(doc["records"]), "records raw-equal,", 24 * len(doc["records"]), "B")


def register():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        windows.append(dict(
            id=f"node115-risk-location-{va:x}", target="node115", component="risk",
            label="panic Location %s:%d:%d (%#x)" % (r["file"], r["line"], r["column"], va),
            section=".data.rel.ro", address=va, size=24, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=24,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 probe: Location::caller() at the same l1/src/clearinghouse/ or l1/src/spot_clearinghouse/ path, line and column; name addend from #115 .rela.dyn",
            boundary_basis="24-byte Location object (RELATIVE word to an l1/src/clearinghouse/ or l1/src/spot_clearinghouse/ name, length, line, column); the probe emits it as a complete input section",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":")) + NL, encoding="utf-8")
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("probe.bin", "records.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL, encoding="utf-8")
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
    verify()


if __name__ == "__main__":
    main()
