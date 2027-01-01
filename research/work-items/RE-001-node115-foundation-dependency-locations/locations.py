"""Compare the dependency panic Location records that registered foundation code references with records rustc emits for the same file, line and column.

Static analysis only: the captured binary is read as data and never run.

  locations.py --scan          list the open dependency Location targets of the foundation data closure (refs.tsv) (target.json)
  locations.py --build DIR     write each named file under DIR/hl or DIR/rs at those lines and columns, build with --remap-path-prefix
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
REL = "research/work-items/RE-001-node115-foundation-dependency-locations"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/foundation-dependency-locations.json"
CLOSURE = ROOT / "research/work-items/RE-001-node115-foundation-data-closure/refs.tsv"
PREFIXES = (("/home/ubuntu/hl/code_Mainnet/", "hl/"), ("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/", "rs/"))
DEPENDENCY = (("/home/ubuntu/hl/code_Mainnet/z_vendor/", "vendored-crates"), ("/library/std/", "rust-std"),
              ("/library/alloc/", "rust-alloc"), ("/library/core/", "rust-core"))


def dependency(path):
    for key, tag in DEPENDENCY:
        if key in path:
            return tag
    raise ValueError("no dependency for " + path)


def local(directory, path):
    for prefix, sub in PREFIXES:
        if path.startswith(prefix):
            return directory / sub / path[len(prefix):]
    raise ValueError("no prefix for " + path)
CALL = "c()"
HELPER = chr(35) + "[track_caller] fn c() -> &" + chr(39) + "static core::panic::Location<" + chr(39) + "static> { core::panic::Location::caller() }"
Q = chr(39)
NL = chr(10)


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


def scan():
    node = Node()
    lo, hi = node.section(".data.rel.ro")
    import csv
    rows = []
    for ref in csv.DictReader(CLOSURE.open(), delimiter="\t"):
        ours = ref["covered_by"].startswith("node115-foundation-deplocation-")
        if not ours and (ref["status"] != "open" or ref["kind"] != "panic Location"):
            continue
        slot = int(ref["target"], 16)
        name = node.relative.get(slot)
        if name is None or not lo <= slot < hi or slot + 8 in node.relative or slot + 16 in node.relative:
            raise ValueError("not a Location slot " + ref["target"])
        length, line, column = struct.unpack("<QII", node.read(slot + 8, 16))
        text = node.read(name, length).decode()
        if not text.endswith(".rs") or not any(text.startswith(p) for p, _ in PREFIXES):
            raise ValueError("unexpected file " + text)
        rows.append(dict(address=hex(slot), file=text, line=line, column=column, name_address=hex(name),
                         dependency=dependency(text), first_referrer=ref["first_referrer"],
                         target_body_sha256=digest(node.read(slot, 24))))
    rows.sort(key=lambda r: int(r["address"], 16))
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, records=rows), indent=1, sort_keys=True) + NL)
    for r in rows:
        print(r["address"], r["dependency"], r["file"], r["line"], r["column"])
    print(len(rows), "dependency Location records referenced by registered foundation code")


def source(rows):
    files = {}
    for r in rows:
        files.setdefault(r["file"], set()).add((r["line"], r["column"]))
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
    (directory / "deploc/src").mkdir(parents=True, exist_ok=False)
    (directory / "Cargo.toml").write_text(NL.join(["[workspace]", "members = [\"deploc\"]", "resolver = \"2\"", ""]))
    (directory / "deploc/Cargo.toml").write_text(NL.join(["[package]", "name = \"deploc\"", "version = \"0.1.0\"",
                                                          "edition = \"2021\"", ""]))
    lib = []
    for i, (path, text) in enumerate(sorted(files.items())):
        file = local(directory, path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        lib.append(chr(35) + "[path = \"" + str(file) + "\"] pub mod m" + str(i) + ";")
    (directory / "deploc/src/lib.rs").write_text(NL.join(lib) + NL)
    remap = " ".join("--remap-path-prefix=" + str(directory / sub.rstrip("/")) + "=" + prefix.rstrip("/")
                     for prefix, sub in PREFIXES)
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps " + remap)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"], cwd=directory, env=env, check=True)


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob("target/release/deps/deploc-*.rcgu.o")):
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
        print(r["address"], 24, "B raw_equal", body == target, r["file"], r["line"], r["column"])
    print(equal, "of", len(doc["records"]), "records raw-equal,", 24 * len(doc["records"]), "B")


def register():
    doc = json.loads((HERE / "records.json").read_text())
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        windows.append(dict(
            id=f"node115-foundation-deplocation-{va:x}", target="node115", component="foundation", dependency=r["dependency"],
            label="panic Location %s:%d:%d (%#x)" % (r["file"], r["line"], r["column"], va),
            section=".data.rel.ro", address=va, size=24, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=24,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 probe: a track_caller helper called at the same remapped dependency path, line and column; name addend from #115 .rela.dyn",
            boundary_basis="24-byte Location object (RELATIVE word to a dependency file name, length, line, column); the probe emits it as a complete input section",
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
    verify()


if __name__ == "__main__":
    main()
