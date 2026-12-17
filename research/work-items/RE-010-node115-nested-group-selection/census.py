"""RE-010 #3924. Rebuild both outer group selectors with their six collectors."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-010-node115-dispatch-low-group-router"
LIB = BASE.parent / "RE-010-node115-dispatch-low-asset-scopes/lib"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
import x86_115 as X

WINDOW_PREFIX = "node115-fp-ad-group-pair-"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
FLAGS = ["-Ccodegen-units=16", "-Clto=thin", "--crate-type=bin", "--crate-name=groups",
         "--emit=obj", "-Cllvm-args=--rotation-max-header-size=0"]
LIBFLAGS = ["--crate-type=rlib", "--crate-name=classifier", "-Ccodegen-units=256"]
# Each column has a distinct context, table, and caller FDE.
ROUTES = {
    "check": (407, 0x4d90ba0, 0x4d90d40),
    "asset": (295, 0x50d6980, 0x50d6ab0),
    "order": (363, 0x50d73a0, 0x50d79d0),
    "batch": (379, 0x50d6d60, 0x50d6be0),
    "cancel": (363, 0x50d7860, 0x50d6ee0),
    "cancel_by_cloid": (379, 0x50d76e0, 0x50d7050),
    "net": (460, 0x50d71d0, 0x50d7510),
}
OTHER = {
    "table": (0x914eb8, 0x915028), "liquidate": (0x523f7f0, 0x523ff20),
    "vault_distribute": (0x532fb80,)*2, "vault_transfer": (0x532fb80,)*2,
    "create_vault": (0x532eb50,)*2, "vault_modify": (0x532edc0,)*2,
}
CALLS = ["table", "order", "liquidate", "cancel_by_cloid", "batch", "net",
         "vault_distribute", "create_vault", "vault_modify", "vault_transfer", "asset", "cancel"]
HELPERS = {
    "classify": ("13asset_46aac0017h", 9, 0x64e5b38),
    "advance": ("3net7advance17h", 4, 0x513b420),
    "insert": ("6insert17h", 4, 0x51d20f0),
    "drop": ("4drop17h", 4, 0x5242f10),
    "resume": ("_Unwind_Resume", 4, 0x63f0a50),
    "panic": ("panic_in_cleanup", 9, 0x64df4c0),
}
GOT = {0x64e5b38: 0x46aac00, 0x64df4c0: 0x1680cab}
CALLERS = [(0x5921e20, 0x5922223, 0x5922405), (0x5921480, 0x5921883, 0x5921a65)]


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(img, va, n):
    off = img.offset(va)
    return img.blob[off:off+n]


def fde(img, va):
    start, end = img.exact_fde(va)
    require(start == va, "interior entry")
    return read(img, start, end-start)


def dest(code, start, off):
    return start + off + 4 + struct.unpack_from("<i", code, off)[0]


def symbols(elf, section):
    rels = elf.get_section_by_name(".rela" + section)
    syms = elf.get_section(rels["sh_link"])
    for r in rels.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                   symbol=name, width=4)


def extract(td):
    found = {}
    for obj in td.glob("groups*.o"):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object")
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                m = re.fullmatch(r"_ZN6groups(?:6router)?\d+([a-z_]+)17h[0-9a-f]{16}E", sym.name)
                if not m or m[1] not in ROUTES or sym["st_shndx"] == "SHN_UNDEF":
                    continue
                name = m[1]
                sc = elf.get_section(sym["st_shndx"])
                require(name not in found and sc.name == ".text." + sym.name and
                        sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                        sym["st_size"] == sc.data_size, "complete function")
                arms = []
                if name == "check":
                    table = ".rodata." + sym.name
                    require(elf.get_section_by_name(table).data() == bytes(368), "table extent")
                    for r in symbols(elf, table):
                        require(r["kind"] == 2 and r["offset"] == 4*len(arms) and
                                r["symbol"] == sc.name, "table relocation")
                        arms.append(r["addend"] - r["offset"])
                    require(len(arms) == 92, "arm count")
                found[name] = sym.name, sc.data(), list(symbols(elf, sc.name)), arms
    require(found.keys() == ROUTES.keys(), "missing function")
    return found


def compile_copy(shift, tests, inspect=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        td = Path(folder) / "probe"
        td.mkdir()
        source = td / "main.rs"
        source.write_bytes((BASE / "main.rs").read_bytes())
        subprocess.run(["patch", "-s", "--fuzz=0", "main.rs"], input=(HERE/"nested.patch").read_bytes(),
                       cwd=td, check=True)
        src = source.read_text().replace("0x7c0", hex(0x7c0 + shift))
        source.write_text(src)
        subprocess.run([*RUST, *LIBFLAGS, str(LIB/"lib.rs")], cwd=td, check=True)
        link = ["--extern", "classifier=libclassifier.rlib", "main.rs"]
        subprocess.run([*RUST, *FLAGS, *link], cwd=td, check=True)
        result = extract(td)
        if inspect is not None:
            inspect(td)
        if tests:
            subprocess.run([*RUST, "--test", *link, "-o", "controls"], cwd=td, check=True)
            subprocess.run(["./controls", "--test-threads=1"], cwd=td, check=True)
        return sha(src.encode()), result


def validate_table(native, va, table, arms):
    offsets = [table + x - va for x in struct.unpack("<92i", native)]
    require(offsets == arms and all(0 <= x < 407 for x in offsets), "switch destination")
    require([arms[i] for i in (2, 3, 4, 13, 52)] == [0xc9, 0x12f, 0xa7, 0xef, 0x25], "limits/nesting")


def validate_field(code, va, row):
    require(dest(code, va, row["offset"]) == row["target_va"], "redirected " + row["role"])


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted mutation")


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def bind(name, col, symbol, code, target, fields, va):
    roles = ["classify", "insert", "drop", "drop", "resume", "panic"]
    if name == "check":
        roles = CALLS
    elif name == "net":
        roles.insert(1, "advance")
    elif name == "asset":
        roles[1:3] = ["drop", "insert"]
    for r, role in zip(fields, roles, strict=True):
        if role in HELPERS:
            fragment, kind, addr = HELPERS[role]
        elif role == "table":
            fragment, kind, addr = ".rodata." + symbol, 2, OTHER[role][col]
        else:
            fragment, kind = f"{len(role)}{role}17h", 4
            addr = ROUTES[role][col+1] if role in ROUTES else OTHER[role][col]
        off = r["offset"]
        require(r["kind"] == kind and r["addend"] == -4 and fragment in r["symbol"]
                and code[off:off+4] == bytes(4), "relocation " + role)
        r.update(role=role, target_va=addr)
        validate_field(target, va, r)
        reject(validate_field, flip(target, off), va, r)


def build(tests):
    img = X.load_image()
    doc = dict(target_sha256=X.SHA256, rustc=RUST, flags=FLAGS, classifier=LIBFLAGS,
               sources={}, tables={}, helpers={}, records=[])
    for path in [HERE/"nested.patch", BASE/"main.rs", LIB/"lib.rs", LIB/"err.rs",
                 ROOT/"src/node115-alt-trading-first-party/src/l1_map.rs",
                 *(LIB.parent.parent/"RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src"/f
                   for f in ("dexes.rs", "meta.rs", "resolve.rs"))]:
        doc["sources"][path.name if path.parent == HERE else str(path.relative_to(ROOT))] = sha(path.read_bytes())
    for slot, addr in GOT.items():
        require(img.relative()[slot] == addr, "GOT")
    plt = read(img, 0x63f0a50, 6)
    require(plt[:2] == b"\xff\x25" and dest(plt, 0x63f0a50, 2) == 0x64ee178, "unwind PLT")
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        rel, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        require(rel["r_info_type"] == 7 and rel["r_addend"] == 0 and
                elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume",
                "unwind import")
    for a in [*GOT.values(), 0x513b420, 0x51d20f0, 0x5242f10, 0x532fb80, 0x532eb50,
              0x532edc0, 0x523f7f0, 0x523ff20]:
        b = fde(img, a)
        doc["helpers"][hex(a)] = dict(size=len(b), sha256=sha(b))
    blob = bytearray()
    for col, (copy, shift) in enumerate([("timed", 0), ("recording", 0xb70)]):
        source_sha, found = compile_copy(shift, tests)
        doc["sources"][copy] = source_sha
        start, call1, call2 = CALLERS[col]
        caller = fde(img, start)
        router = ROUTES["check"][col+1]
        for call in (call1, call2):
            require(caller[call-start] == 0xe8 and dest(caller, start, call-start+1) == router, "caller")
        table = OTHER["table"][col]
        native = read(img, table, 368)
        arms = found["check"][3]
        validate_table(native, router, table, arms)
        for i in range(92):
            reject(validate_table, flip(native, 4*i), router, table, arms)
        doc["tables"][copy] = dict(caller=start, calls=[call1, call2], caller_sha256=sha(caller),
                                   table=table, target_hex=native.hex(), compiled_offsets=arms)
        for name, (size, *starts) in ROUTES.items():
            va = starts[col]
            target = fde(img, va)
            sym, code, fields, _ = found[name]
            require(len(code) == size == len(target), "extent " + name)
            bind(name, col, sym, code, target, fields, va)
            metrics = compare(code, target, fields)
            require(metrics["relocation_qualified"], "difference " + name)
            if name == "check":
                tests_at = [0xab, 0xcd, 0xf3, 0x133]
                for i in tests_at:
                    require(target[i+4:i+8] == struct.pack("<I", 10001), "guard")
                changes = [i+4 for i in tests_at] + [0x28, 0x13b]
            else:
                changes = [target.index(bytes.fromhex("3da2010000"))+1,
                           target.index(bytes.fromhex("66c7037401"))+3]
            for off in changes:
                require(not compare(code, flip(target, off), fields)["relocation_qualified"], "operand")
            doc["records"].append(dict(copy=copy, variant=name, start=va, end=va+size, symbol=sym,
                                       source_body_sha256=sha(code), target_body_sha256=sha(target),
                                       source_offset=len(blob), target_hex=target.hex(), relocations=fields,
                                       mutations=changes, **metrics))
            blob.extend(code)
    return doc, bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    base = str(HERE.relative_to(ROOT))
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
            label=f"Action {r['copy']} group selection {r['variant']}",
            component="action-dispatch", target="node115", start=r["start"], end=r["end"],
            boundary_basis="Complete #115 .eh_frame FDE, incoming calls and complete rustc function section",
            target_body_sha256=r["target_body_sha256"], source_kind="first-party rebuild",
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]), evidence=census,
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--tests", action="store_true")
    args = parser.parse_args()
    doc, bodies = build(args.tests)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    print(HERE.name, X.SHA256)
    rows = doc["records"]
    for row in rows:
        print(row["copy"], row["variant"], hex(row["start"]),
              hex(row["end"]), "raw", row["raw_equal_bytes"], "/", row["bytes"],
              "fields", len(row["relocations"]))
    print(len(rows), "FDEs", {k: sum(r[k] for r in rows) for k in
          ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes", "raw_equal", "relocation_qualified")})
    print("Rejected", sum(len(r["mutations"]) for r in rows), "operand changes and", sum(len(r["relocations"]) for r in rows), "redirects and 184 table changes")
