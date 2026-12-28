"""Compare the panic Location records that orderbook functions read but no data window covers yet with records rustc emits for the same file, line and column.

Static analysis only: the captured binary is read as data and never run.

  locations.py --scan          take the open location rows of the orderbook data inventory (coverage.tsv) that no data window covers yet (target.json)
  locations.py --build DIR     write each named file under DIR/l1/src or DIR/hl at those lines and columns, build with --remap-path-prefix
  locations.py --objects DIR   read the probe Location sections, write probe.bin and records.json
  locations.py --verify        recheck records.json and probe.bin against node 115
  locations.py --register      register one data window per node 115 record, under the component that owns the file

The orderbook functions only read these records (inlined panics of other modules); the owner comes from the file
name: research/components.json patterns for l1/src files, the dependency tag for vendored crates.
"""
import argparse, fnmatch, hashlib, io, json, os, struct, subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-006-i3915-orderbook-foreign-locations"
INVENTORY = ROOT / "research/work-items/RE-006-i3915-orderbook-data-inventory/coverage.tsv"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/orderbook-foreign-locations.json"
VENDOR = "/home/ubuntu/hl/code_Mainnet/"
CALL = "c()"
Q = chr(39)
NL = chr(10)
HELPER = chr(35) + "[track_caller] pub(crate) fn c() -> &" + Q + "static core::panic::Location<" + Q + "static> { core::panic::Location::caller() }" + NL


def digest(data):
    return hashlib.sha256(data).hexdigest()


def owner(path):
    """(component, dependency) of a Location file name."""
    if path.startswith(VENDOR + "z_vendor/"):
        return "orderbook", "vendored-crates"
    if not path.startswith("l1/src/"):
        raise ValueError("no owner for " + path)
    short = "l1/" + path[len("l1/src/"):]
    comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
    hits = [c["id"] for c in comps if c["id"] != "l1-shared" and any(fnmatch.fnmatch(short, p) for p in c["patterns"])]
    if len(hits) != 1:
        raise ValueError("owner of %s: %r" % (path, hits))
    return hits[0], None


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


def book_locations():
    """The book-locations packet script: its probe source writer and object reader are reused unchanged."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("book_locations", HERE.parent / "RE-006-i3915-orderbook-book-locations/locations.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registered():
    """Extents of node 115 data windows other packets registered (this packet's own ids excluded)."""
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    return sorted((w["address"], w["address"] + w["size"], w["id"])
                  for w in byte_progress.load_registry(ROOT, "research/data-windows.json").get("data_windows", [])
                  if w.get("target") == "node115" and not w["id"].startswith("node115-ob-foreign-location-"))


def scan():
    node = Node()
    rows, taken = [], []
    data = registered()
    for line in INVENTORY.read_text(encoding="utf-8").splitlines()[1:]:
        address, section, kind, window = line.split(chr(9))[:4]
        if kind != "location" or window != "open":
            continue
        slot = int(address, 16)
        cover = next((i for a, e, i in data if a < slot + 24 and slot < e), None)
        if cover:
            taken.append((address, cover))
            continue
        name = node.relative[slot]
        if slot + 8 in node.relative or slot + 16 in node.relative:
            raise ValueError("relocation inside " + address)
        length, ln, column = struct.unpack("<QII", node.read(slot + 8, 16))
        text = node.read(name, length).decode()
        component, dependency = owner(text)
        rows.append(dict(address=hex(slot), file=text, line=ln, column=column, name_address=hex(name),
                         component=component, dependency=dependency, target_body_sha256=digest(node.read(slot, 24))))
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, records=rows), indent=1) + NL, encoding="utf-8")
    for r in rows:
        print(r["address"], r["component"], r["dependency"] or "-", r["file"], r["line"], r["column"])
    for address, cover in taken:
        print(address, "already registered as", cover)
    print(len(rows), "open Location rows of the orderbook data inventory not yet a data window;", len(taken), "already registered")


def local(directory, path):
    if path.startswith(VENDOR):
        return directory / "hl" / path[len(VENDOR):]
    return directory / path


def build(directory):
    rows = json.loads((HERE / "target.json").read_text(encoding="utf-8"))["records"]
    files = book_locations().source(rows)
    (directory / "l1/src").mkdir(parents=True, exist_ok=False)
    (directory / "Cargo.toml").write_text(NL.join(["[workspace]", "members = [\"l1\"]", "resolver = \"2\"", ""]), encoding="utf-8")
    (directory / "l1/Cargo.toml").write_text(NL.join(["[package]", "name = \"l1\"", "version = \"0.1.0\"",
                                                      "edition = \"2021\"", ""]), encoding="utf-8")
    lib = []
    for i, (path, text) in enumerate(sorted(files.items())):
        file = local(directory, path)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
        rel = path[len("l1/src/"):] if path.startswith("l1/src/") else "../../" + str(file.relative_to(directory))
        lib.append(chr(35) + "[path = \"" + rel + "\"] pub mod m" + str(i) + ";")
    (directory / "l1/src/lib.rs").write_text(HELPER + NL.join(lib) + NL, encoding="utf-8")
    remap = ("--remap-path-prefix=l1/src/../../hl=" + VENDOR.rstrip("/") +
             " --remap-path-prefix=" + str(directory / "hl") + "=" + VENDOR.rstrip("/"))
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps " + remap)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"], cwd=directory, env=env, check=True)
    print("built", len(files), "probe files with", subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())


def objects(directory):
    target = json.loads((HERE / "target.json").read_text(encoding="utf-8"))["records"]
    found = book_locations().probe_records(directory)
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
    print("probe Location sections", len(found), "for", len(rows), "node 115 records")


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
        if (r["component"], r["dependency"]) != owner(r["file"]):
            raise ValueError("owner " + r["address"])
        if body[:8] != bytes(8) or target[:8] != bytes(8) or digest(target) != r["target_body_sha256"]:
            raise ValueError("record " + r["address"])
        equal += body == target
        print(r["address"], 24, "B raw_equal", body == target, r["component"], r["file"], r["line"], r["column"])
    print(equal, "of", len(doc["records"]), "records raw-equal,", 24 * len(doc["records"]), "B")


def register():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        w = dict(
            id=f"node115-ob-foreign-location-{va:x}", target="node115", component=r["component"],
            label="panic Location %s:%d:%d (%#x)" % (r["file"], r["line"], r["column"], va),
            section=".data.rel.ro", address=va, size=24, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=24,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 probe: Location::caller() at the same path, line and column; name addend from node 115 .rela.dyn",
            boundary_basis="24-byte Location object (RELATIVE word to the file name, length, line, column); the probe emits it as a complete input section",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"]))
        if r["dependency"]:
            w["dependency"] = r["dependency"]
        windows.append(w)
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
