"""RE-010 #3924. Two separate links for the two timed SystemSpotSend layouts."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MODEL = ROOT / "research/work-items/RE-010-node115-dispatch-high-spot-send-drop"
INIT = ROOT / "research/work-items/RE-004-node115-open-order-row/3d1e770.hex"
SIZE = 611
# entry, request continuation, router site, entry-wrapper site
COPIES = {"timed": (0x5869130, 0x54E9610, 0x55FA599, 0x5519EC9),
          "recording": (0x5868EC0, 0x54E6510, 0x55FB669, 0x54F8EA9)}
# Exact disp32 or rel32 field, ELF kind, instruction prefix, role, target.
FIELDS = [
    (0x42, 4, "e8", "8Accounts3get", 0x4EF4480),
    (0x49, 9, "4c8b2d", "3ext7DEFAULT", 0x64E71A8),
    (0x7b, 2, "488d0d", "vtable", 0x64AA698),
    (0x82, 2, "4c8d05", "location", 0x64AA6C0),
    (0x95, 9, "ff15", "4Once4call", 0x64DF9F0),
    (0x166, 4, "e8", "transfer", None),
    (0x18a, 9, "ff15", "_rjem_sdallocx", 0x64DF4A0),
    (0x1ba, 2, "f30f6f0d", "6SYSTEM", 0x7C87EF),
    (0x1cc, 2, "660f6e15", "6SYSTEM", 0x7C87FF),
    (0x1e9, 4, "e8", "9is_system", 0x4200D90),
    (0x251, 4, "e8", "send..Receipt$C$send..Error", 0x5946430),
    (0x259, 4, "e8", "_Unwind_Resume", 0x63F0A50),
    (0x25f, 9, "ff15", "16panic_in_cleanup", 0x64DF4C0),
]
GOT = {0x64E71A8: 0x64FD9B0, 0x64DF9F0: 0x5C87D50, 0x64DF4A0: 0x635DE30,
       0x64DF4C0: 0x1680CAB}
CARGO = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
        "-Coverflow-checks=yes", "-Ccodegen-units=16"]
LINK = ["-Clto=thin", "--extern", "ext=libext.rlib", "-Clink-arg=-Wl,--emit-relocs",
        "-Clink-arg=-Wl,--no-relax", "-Clink-arg=-Wl,--strip-debug"]
BRANCH = "-Cllvm-args=-disable-branch-fold"


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(data, base, off, op):
    prefix = bytes.fromhex(op)
    check(data[off-len(prefix):off] == prefix, f"opcode at +{off:#x}")
    return base + off + 4 + struct.unpack_from("<i", data, off)[0]


class Image:
    def __init__(self, stream):
        self.elf = ELFFile(stream)
        self.relative = {r["r_offset"]: r["r_addend"]
                         for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
        self.tab = self.elf.get_section_by_name(".symtab")
        if self.tab:
            self.names = {s["st_value"]: s.name for s in self.tab.iter_symbols() if s.name}

    def read(self, va, size):
        offset, = self.elf.address_offsets(va, size)
        self.elf.stream.seek(offset)
        return self.elf.stream.read(size)

    def got(self, slot):
        g = self.elf.get_section_by_name(".got")
        check(g["sh_addr"] <= slot <= g["sh_addr"] + g["sh_size"] - 8, "GOT bounds")
        return self.relative[slot]

    def resume(self, va):
        slot = dest(self.read(va, 6), va, 2, "ff25")
        r, = [r for r in self.elf.get_section_by_name(".rela.plt").iter_relocations()
              if r["r_offset"] == slot]
        name = self.elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
        check(r["r_info_type"] == 7 and name == "_Unwind_Resume", "resume PLT")


def static_data(img, default, table, location, literal, native):
    check(img.read(literal, 20) == b"\x22" * 20, "system address")
    return dict(lazy_data(img, default, table, location, native), system=literal)


def lazy_data(img, default, table, location, native):
    check(img.read(default, 72) == bytes(64) + struct.pack("<Q", 3), "LazyLock storage")
    init = img.relative[default]
    expected = bytes.fromhex(INIT.read_text())
    check(len(expected) == 43 and img.read(init, 43) == expected, "epoch constructor")
    check(img.read(table, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0), "closure header")
    methods = [img.relative[table + i] for i in (24, 32)]
    if native:
        check(init == 0x3D1E770 and methods == [0x561FC40, 0x5613900], "node lazy pointers")
    else:
        check("ext..Account" in img.names[init] and "default" in img.names[init], "default method")
        check("vtable.shim" in img.names[methods[0]] and "call_once_force" in img.names[methods[1]],
              "closure methods")
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
    check(img.read(location, 24) == struct.pack("<QQII", 0, len(path), 219, 20), "Once Location")
    check(img.read(img.relative[location], len(path)) == path, "Once path")
    return dict(initializer=init, methods=methods, location=location)


def target():
    check(sha(NODE.read_bytes()) == SHA, "node 115 hash")
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    with NODE.open("rb") as stream:
        img = Image(stream)
        for slot, pointer in GOT.items():
            check(img.got(slot) == pointer, "node GOT")
        img.resume(0x63F0A50)
        static_data(img, GOT[0x64E71A8], 0x64AA698, 0x64AA6C0, 0x7C87EF, True)
        out = {}
        for copy, (start, continuation, *callers) in COPIES.items():
            check(f" pc={start:016x}..{start+SIZE:016x}" in frames, "handler FDE")
            for va in (continuation, 0x5946430, 0x561FC40, 0x5613900):
                check(f" pc={va:016x}.." in frames, "callee FDE")
            for call in callers:
                check(dest(img.read(call, 5), call, 1, "e8") == start, "caller")
            out[copy] = img.read(start, SIZE)
        return out


def inspect(binary, copy, negative=False):
    with binary.open("rb") as stream:
        img = Image(stream)
        func, = [s for s in img.tab.iter_symbols() if s.name.startswith("_ZN4send4send17h")]
        va, size = func["st_value"], func["st_size"]
        body = img.read(va, size)
        if negative:
            return body.hex()
        check(size == SIZE, "symbol extent")
        rels = [r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()
                if va <= r["r_offset"] < va + size]
        fields, resolved = [], {}
        for r, (off, kind, op, role, target_va) in zip(rels, FIELDS, strict=True):
            check((r["r_offset"] - va, r["r_info_type"]) == (off, kind), "kind or offset")
            sym = img.tab.get_symbol(r["r_info_sym"])
            base, add = sym["st_value"], r["r_addend"]
            address = dest(body, va, off, op)
            if role == "transfer":
                role, target_va = copy + "_transfer", COPIES[copy][1]
            if kind == 9:
                check(add == -4 and role in sym.name and img.got(address) == base, "linked GOT")
            elif role == "_Unwind_Resume":
                check(sym.name == role and add == -4, "resume symbol")
                img.resume(address)
            else:
                check(address == base + add + 4, "linked displacement")
                if kind == 4:
                    check(role in img.names[address], "wrong direct callee")
                elif role == "6SYSTEM":
                    check(role in sym.name and address == base + (16 if off == 0x1cc else 0), "literal")
            resolved[off] = address
            fields.append(dict(offset=off, kind=kind, width=4, addend=add, symbol_value=base,
                               symbol=sym.name, role=role, rebuilt=address, destination=target_va))
        data = static_data(img, img.got(resolved[0x49]), resolved[0x7b], resolved[0x82],
                           resolved[0x1ba], False)
        return dict(body=body.hex(), va=va, elf_sha256=sha(binary.read_bytes()), data=data, fields=fields)


@contextmanager
def compiler(source):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        model = folder / "model"
        model.mkdir()
        for name in ("Cargo.toml", "Cargo.lock", "release.rs"):
            shutil.copyfile(MODEL / name, model / name)
        env = dict(os.environ, CARGO_HOME=str(folder / "home"), CARGO_TARGET_DIR=str(folder / "target"),
                   CARGO_BUILD_JOBS="6")
        subprocess.run(CARGO, cwd=model, check=True, env=env)
        for name in ("ext.rs", "send.rs"):
            shutil.copyfile(source / name, folder / name)
        deps = Path("target/release/deps")
        alloc, = (folder / deps).glob("libtikv_jemallocator-*.rlib")
        native, = (folder / "target/release/build").glob("tikv-*/out/lib")
        subprocess.run(RUST + ["--crate-type=rlib", "ext.rs"], cwd=folder, check=True)
        cmd = RUST + LINK + ["--extern", "tikv_jemallocator=" + str(alloc.relative_to(folder)),
                             "-L", f"dependency={deps}", "-L", "native=" + str(native.relative_to(folder)),
                             "send.rs", "-o", "trial"]
        yield folder, cmd


def build(negative=False):
    with compiler(HERE) as (folder, cmd):
        results = {}
        for copy in COPIES:
            extra = ["--cfg", "recording"] if copy == "recording" else []
            subprocess.run(cmd + [BRANCH] + extra, cwd=folder, check=True)
            results[copy] = inspect(folder / "trial", copy)
        if negative:
            subprocess.run(cmd, cwd=folder, check=True)
            results["control"] = inspect(folder / "trial", "timed", True)
        return results


def compare(link, node, copy):
    start, continuation, *_ = COPIES[copy]
    body = bytes.fromhex(link["body"])
    check(len(body) == len(node) == SIZE, "size")
    mask = set()
    for r, (off, kind, op, role, target_va) in zip(link["fields"], FIELDS, strict=True):
        if role == "transfer":
            role, target_va = copy + "_transfer", continuation
        check((r["offset"], r["kind"], r["width"], r["role"]) == (off, kind, 4, role), "field")
        check(dest(body, link["va"], off, op) == r["rebuilt"], "compiler destination")
        check(dest(node, start, off, op) == target_va == r["destination"], "target destination")
        mask.update(range(off, off+4))
    diffs = [i for i, (x, y) in enumerate(zip(body, node)) if x != y]
    check(set(diffs) <= mask, "unmasked difference")
    return diffs


def controls(link, node, copy):
    for i in range(len(node)):
        changed = bytearray(node)
        changed[i] ^= 1
        try:
            compare(link, changed, copy)
        except ValueError:
            continue
        raise ValueError(f"mutation accepted at {i}")
    other, = set(COPIES) - {copy}
    changed = bytearray(node)
    struct.pack_into("<i", changed, 0x166, COPIES[other][1] - (COPIES[copy][0]+0x16a))
    try:
        compare(link, changed, copy)
    except ValueError as exc:
        check(str(exc) == "target destination", "wrong reason")
        return dict(rejected_bit_flips=len(node), rejected_transfer=hex(COPIES[other][1]))
    raise ValueError("accepted sibling continuation")


def measure():
    version = subprocess.check_output(RUST[:2]+["-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    nodes = target()
    first = build(negative=True)
    control = bytes.fromhex(first.pop("control"))
    check(first == build(), "two-build difference")
    rows = []
    for copy, link in first.items():
        start, _, *sites = COPIES[copy]
        node = nodes[copy]
        diffs = compare(link, node, copy)
        rows.append(dict(copy=copy, start=start, end=start+SIZE, callers=sites,
                         target_sha256=sha(node), source_body_sha256=sha(bytes.fromhex(link["body"])),
                         linked=link, differing_offsets=diffs, raw_equal=SIZE-len(diffs),
                         non_relocation_equal=SIZE-4*len(FIELDS), controls=controls(link, node, copy)))
    mask = {i for off, *_ in FIELDS for i in range(off, off+4)}
    outside = [i for i, (a, b) in enumerate(zip(control, nodes["timed"])) if a != b and i not in mask]
    check(len(control) == SIZE and outside, "ordinary branch folding should fail")
    sources = [HERE/"send.rs", HERE/"ext.rs", MODEL/"Cargo.toml", MODEL/"Cargo.lock", MODEL/"release.rs", INIT]
    return dict(component="action-dispatch", issue=3924, node_sha256=SHA, compiler=version,
                cargo=CARGO, rustc=RUST, link=LINK+[BRANCH], identical_builds=2,
                inputs={p.name: sha(p.read_bytes()) for p in sources}, copies=rows,
                default_branch_folding_body=control.hex(), default_unmasked_differences=outside)


if __name__ == "__main__":
    print(HERE.name, SHA)
    record = measure()
    check(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104) == record, "record drift")
    for row in record["copies"]:
        check((HERE / (row["copy"]+".hex")).read_text().strip() == row["linked"]["body"], "body drift")
        print(row["copy"], hex(row["start"]), "two identical links", row["linked"]["elf_sha256"])
        print(row["raw_equal"], "of 611 raw, 559 of 559 non-relocation, 13 bindings", row["controls"])
    print("ordinary branch folding rejected", len(record["default_unmasked_differences"]), "differences")
