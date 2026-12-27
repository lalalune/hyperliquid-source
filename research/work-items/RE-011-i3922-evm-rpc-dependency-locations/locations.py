"""Compare six dependency panic Location records that evm-rpc functions read with records rustc emits for the same file, line and column.

Static analysis only: the captured binary is read as data and never run.

  locations.py --build DIR     write each named file under DIR/hl at those lines and columns, build with --remap-path-prefix
  locations.py --objects DIR   read the probe Location sections, write probe.bin and records.json
  locations.py --verify        recheck records.json and probe.bin against #115
  locations.py --register      write the shard; land.py adds it to the index

Method and code: RE-001-i3914-l1-shared-dependency-locations. A Location is 24 bytes: a pointer to the file name (one R_X86_64_RELATIVE word in #115,
an R_X86_64_64 relocation in the probe object), the name length, the line and the column (u32 each).
"""
import argparse, hashlib, io, json, os, struct, subprocess, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-011-i3922-evm-rpc-dependency-locations"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/evm-rpc-dependency-locations-1226.json"
PREFIXES = (("/home/ubuntu/hl/code_Mainnet/", "hl/"), ("z_forks/", "z_forks/"))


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
    (directory / "rpcdeploc/src").mkdir(parents=True, exist_ok=False)
    (directory / "Cargo.toml").write_text(NL.join(["[workspace]", "members = [\"rpcdeploc\"]", "resolver = \"2\"", ""]))
    (directory / "rpcdeploc/Cargo.toml").write_text(NL.join(["[package]", "name = \"rpcdeploc\"", "version = \"0.1.0\"",
                                                          "edition = \"2021\"", ""]))
    lib = []
    for i, (path, text) in enumerate(sorted(files.items())):
        file = local(directory, path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        lib.append(chr(35) + "[path = \"../../" + str(file.relative_to(directory)) + "\"] pub mod m" + str(i) + ";")
    (directory / "rpcdeploc/src/lib.rs").write_text(NL.join(lib) + NL)
    remap = " ".join("--remap-path-prefix=" + str(directory / sub.rstrip("/")) + "=" + prefix.rstrip("/")
                     for prefix, sub in PREFIXES)
    remap += " " + " ".join("--remap-path-prefix=rpcdeploc/src/../../" + sub.rstrip("/") + "=" + prefix.rstrip("/")
                             for prefix, sub in PREFIXES)
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps " + remap)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"], cwd=directory, env=env, check=True)


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob("target/**/release/deps/rpcdeploc-*.rcgu.o")):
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
                                                       probe_records=len(found), records=rows), indent=1) + NL)
    print("probe Location sections", len(found), "for", len(rows), "#115 records")


def verify():
    node = Node()
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "probe.bin").read_bytes()
    if digest(blob) != doc["probe_sha256"]:
        raise ValueError("probe.bin digest")
    target = json.loads((HERE / "target.json").read_text())
    keys = ("address", "file", "line", "column", "name_address", "target_body_sha256")
    if doc["target_sha256"] != SHA or target["target_sha256"] != SHA:
        raise ValueError("target digest")
    if [{k: r[k] for k in keys} for r in doc["records"]] != [{k: r[k] for k in keys} for r in target["records"]]:
        raise ValueError("records are not exactly target.json")
    if len(blob) != 24 * doc["probe_records"] or any(not 0 <= r["source_offset"] <= len(blob) - 24 for r in doc["records"]):
        raise ValueError("probe.bin length")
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
        if digest(body) != r["source_body_sha256"] or body != target:
            raise ValueError("probe body " + r["address"])
        equal += body == target
        print(r["address"], 24, "B raw_equal", body == target, r["file"], r["line"], r["column"])
    print(equal, "of", len(doc["records"]), "records raw-equal,", 24 * len(doc["records"]), "B")


def register():
    doc = json.loads((HERE / "records.json").read_text())
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        windows.append(dict(
            id=f"node115-evm-rpc-deplocation-{va:x}", target="node115", component="evm-rpc", dependency="vendored-crates",
            label="panic Location %s:%d:%d (%#x), dependency data read by %d evm-rpc functions" % (r["file"], r["line"], r["column"], va, len(r["functions"])),
            section=".data.rel.ro", address=va, size=24, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=24,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 probe: a track_caller helper called at the same remapped dependency path, line and column; name addend from #115 .rela.dyn",
            boundary_basis="24-byte Location object (RELATIVE word to a dependency file name, length, line, column); the probe emits it as a complete input section",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":")) + NL)
    print("registered", len(windows), "data windows", 24 * len(windows), "B")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", type=Path)
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        return objects(args.objects.resolve())
    if args.register:
        return register()
    verify()


if __name__ == "__main__":
    main()
