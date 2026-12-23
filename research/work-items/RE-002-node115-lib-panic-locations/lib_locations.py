"""Compare the core, alloc and std panic Location records in node #115 with records rustc 1.95.0 emits for the same file, line and column.

Static analysis only: the captured binary is read as data and never run.

  lib_locations.py --scan          list the unregistered library Location records of #115 (target.json)
  lib_locations.py --build DIR     write each library file under DIR/rK/rs at those lines and columns, build each round
  lib_locations.py --objects DIR   read the probe Location sections of every round, write probe.bin and records.json
  lib_locations.py --verify        recheck records.json and probe.bin against #115
  lib_locations.py --register      register one data window per #115 record

A Location is 24 bytes: a pointer to the file name (one R_X86_64_RELATIVE word in #115, an R_X86_64_64
relocation in the probe object), the name length (u64), the line and the column (u32 each).
Two places on one line closer than the call text cannot share a file, so places are split into rounds;
each round is its own build of the same remapped file names.
"""
import argparse, bisect, hashlib, io, json, os, re, struct, subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/dep-lib-panic-locations.json"
RUSTC = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"
LIB = RUSTC + "library/"
DEPENDENCY = (("/library/std/", "rust-std"), ("/library/alloc/", "rust-alloc"), ("/library/core/", "rust-core"))
Q = chr(39)
NL = chr(10)
H = chr(35)
CALL = "c(),"
HELPER = H + "[track_caller] fn c() -> &" + Q + "static core::panic::Location<" + Q + "static> { core::panic::Location::caller() }"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dependency(path):
    for key, tag in DEPENDENCY:
        if key in path:
            return tag
    raise ValueError("no dependency for " + path)


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if digest(self.data) != SHA:
            raise ValueError("target digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = list(self.elf.iter_sections())
        rel = list(self.elf.get_section_by_name(".rela.dyn").iter_relocations())
        self.relative = {r["r_offset"]: r["r_addend"] for r in rel if r["r_info_type"] == 8}
        self.any_reloc = {r["r_offset"] for r in rel}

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


def WITHDRAWN(shard):
    """vaults-relro shards: their owner (vaults-lead) is withdrawing every row that doubles a library window."""
    return "vaults-relro" in shard


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    ws = list(reg["windows"])
    for s in reg["shards"]:
        ws += json.loads((ROOT / s).read_bytes())["windows"]
    ws = sorted((w for w in ws if w.get("target") == "node115"), key=lambda w: w["start"])
    dreg = json.loads((ROOT / "research/data-windows.json").read_bytes())
    ds = list(dreg.get("data_windows", []))
    for s in dreg["shards"]:
        if s != SHARD and not WITHDRAWN(s):
            x = json.loads((ROOT / s).read_bytes())
            ds += x.get("data_windows", x.get("windows", []))
    ds = sorted((d["address"], d["address"] + d["size"], d["id"]) for d in ds if d.get("target") == "node115")
    return ws, ds


def lea_xrefs(code, base, lo, hi):
    out = {}
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        p = m.start()
        dest = base + p + 7 + struct.unpack_from("<i", code, p + 3)[0]
        if lo <= dest < hi:
            out.setdefault(dest, []).append(base + p)
    return out


def scan():
    node = Node()
    lo, hi = node.section(".data.rel.ro")
    ws, ds = registry()
    starts = [w["start"] for w in ws]
    dstarts = [d[0] for d in ds]

    def covered(a, n):
        i = bisect.bisect_right(dstarts, a + n - 1) - 1
        return ds[i][2] if i >= 0 and ds[i][1] > a else None

    def window_at(va):
        i = bisect.bisect_right(starts, va) - 1
        return ws[i] if i >= 0 and ws[i]["start"] <= va < ws[i]["end"] else None

    ta, te = node.section(".text")
    xref = lea_xrefs(node.read(ta, te - ta), ta, lo, hi)
    rows, skipped = [], []
    for slot, name in sorted(node.relative.items()):
        if not lo <= slot <= hi - 24 or slot + 8 in node.any_reloc or slot + 16 in node.any_reloc:
            continue
        try:
            if node.read(name, len(LIB)) != LIB.encode():
                continue
        except ValueError:
            continue
        length, line, column = struct.unpack("<QII", node.read(slot + 8, 16))
        if not len(LIB) < length < 256:
            continue
        text = node.read(name, length).decode("utf-8", "replace")
        if not text.endswith(".rs"):
            continue
        other = covered(slot, 24)
        if other:
            skipped.append(dict(address=hex(slot), file=text, line=line, column=column, registered_as=other))
            continue
        users = [hex(s) for s in xref.get(slot, [])]
        comps = sorted({w.get("component") for w in (window_at(int(u, 16)) for u in users) if w and w.get("component")})
        rows.append(dict(address=hex(slot), file=text, line=line, column=column, name_address=hex(name),
                         dependency=dependency(text), users=users, user_components=comps,
                         component=comps[0] if len(comps) == 1 else "foundation",
                         target_body_sha256=digest(node.read(slot, 24))))
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, records=rows, already_registered=skipped), indent=1) + NL)
    for r in skipped:
        print("already registered", r["address"], r["file"], r["line"], r["column"], r["registered_as"])
    by = {}
    for r in rows:
        by[r["dependency"]] = by.get(r["dependency"], 0) + 1
    print(len(rows), "unregistered library Location records", json.dumps(by, sort_keys=True), len(skipped), "already registered")


def rounds(rows):
    """Split the (file, line, column) places into rounds in which every line holds its calls without overlap."""
    places = sorted({(r["file"], r["line"], r["column"]) for r in rows})
    out = []
    for f, line, col in places:
        if line < 2 or col < 1:
            raise ValueError("no room for %s:%d:%d" % (f, line, col))
        for rd in out:
            cols = rd.setdefault(f, {}).get(line, [])
            if all(abs(col - c) >= len(CALL) for c in cols):
                rd[f].setdefault(line, []).append(col)
                break
        else:
            out.append({f: {line: [col]}})
    return [{f: v for f, v in rd.items() if v} for rd in out]


def source(lines_of):
    n = sum(len(c) for c in lines_of.values())
    lines = {1: H + "[inline(never)] pub fn all() -> [&" + Q + "static core::panic::Location<" + Q + "static>; %d] { [" % n}
    for line in sorted(lines_of):
        text = ""
        for col in sorted(lines_of[line]):
            text += " " * (col - 1 - len(text)) + CALL
        lines[line] = text
    last = max(lines) + 1
    lines[last] = "] }"
    lines[last + 1] = HELPER
    return "".join(lines.get(i, "") + NL for i in range(1, last + 2))


def build(directory):
    rows = json.loads((HERE / "target.json").read_text())["records"]
    for k, rd in enumerate(rounds(rows)):
        d = directory / ("r%02d" % k)
        (d / "libloc/src").mkdir(parents=True, exist_ok=False)
        (d / "Cargo.toml").write_text(NL.join(["[workspace]", "members = [\"libloc\"]", "resolver = \"2\"", ""]))
        (d / "libloc/Cargo.toml").write_text(NL.join(["[package]", "name = \"libloc\"", "version = \"0.1.0\"",
                                                      "edition = \"2021\"", ""]))
        lib = []
        for i, f in enumerate(sorted(rd)):
            file = d / "rs" / f[len(RUSTC):]
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(source(rd[f]))
            lib.append(H + "[path = \"" + str(file) + "\"] pub mod m" + str(i) + ";")
        (d / "libloc/src/lib.rs").write_text(NL.join(lib) + NL)
        env = dict(os.environ, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-C save-temps --remap-path-prefix=" + str(d / "rs") + "=" + RUSTC.rstrip("/"))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-q"], cwd=d, env=env, check=True)
        print("round", k, "files", len(rd), "places", sum(len(c) for v in rd.values() for c in v.values()))


def probe_records(directory):
    found = {}
    for path in sorted(directory.glob("r*/target/release/deps/libloc-*.rcgu.o")):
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
            found.setdefault((name[:length].decode(), line, column), body)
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
    equal = 0
    for r in doc["records"]:
        va, name = int(r["address"], 16), int(r["name_address"], 16)
        body, target = blob[r["source_offset"]:r["source_offset"] + 24], node.read(va, 24)
        if node.relative.get(va) != name or va + 8 in node.any_reloc or va + 16 in node.any_reloc:
            raise ValueError("slot " + r["address"])
        if node.read(name, len(r["file"])) != r["file"].encode():
            raise ValueError("name " + r["address"])
        if body[:8] != bytes(8) or target[:8] != bytes(8) or digest(target) != r["target_body_sha256"]:
            raise ValueError("record " + r["address"])
        equal += body == target
        print(r["address"], 24, "B raw_equal", body == target, r["file"][len(LIB):], r["line"], r["column"], r["component"])
    print(equal, "of", len(doc["records"]), "records raw-equal,", 24 * len(doc["records"]), "B")
    return equal, len(doc["records"])


def register():
    doc = json.loads((HERE / "records.json").read_text())
    windows = []
    for i, r in enumerate(doc["records"]):
        va = int(r["address"], 16)
        windows.append(dict(
            id="node115-lib-deplocation-%x" % va, target="node115", component=r["component"], dependency=r["dependency"],
            label="panic Location %s:%d:%d (%#x)" % (r["file"][len(RUSTC):], r["line"], r["column"], va),
            section=".data.rel.ro", address=va, size=24, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"], length=24,
                        body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 probe: a track_caller helper called at the same remapped library path, line and column; line, column and name addend read from #115",
            boundary_basis="24-byte Location object (RELATIVE word to a library file name, length, line, column); the probe emits it as a complete input section",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":")) + NL)
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("probe.bin", "records.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL)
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
