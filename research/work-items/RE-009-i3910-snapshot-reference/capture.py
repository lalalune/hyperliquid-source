"""Build the snapshot probe. Extract outgoing symbol edges before touching node text."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-009-i3910-storage-reference-check"
sys.path.insert(0, str(OLD))
import verify

refs = verify.refs
require = refs.require
TOOL = ["rustc", "+1.95.0"]
FLAGS = TOOL + ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                "-Csymbol-mangling-version=v0", "-Awarnings"]
SHIM = HERE.parent / "RE-009-i3910-storage-dec24-file-line-count/harness/jem_shim.rs"
SOURCE = ROOT / "src/node115-db/src/snapshot.rs"
SIZES = {"wide": 421, "narrow": 609, "record": 297, "body": 297, "forward": 297,
         "source": 194, "fold": 403, "prefix": 143, "destination": 199, "output": 202,
         "reserve": 142, "grow": 233}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_probe(folder, archive, case):
    src = folder / "app.rs"
    shutil.copyfile(HERE / "probe.rs", src)
    shutil.copyfile(SOURCE, folder / "snapshot.rs")
    lib = folder / "libjem_shim.rlib"
    cmd = FLAGS + ["--crate-type=rlib", "--crate-name=jem_shim", "-Cembed-bitcode=yes",
                   "-o", lib, SHIM]
    subprocess.run(cmd, cwd=folder, check=True)
    cfg = ["--cfg", case] if case.startswith("neg_") else []
    units = 6 if case == "six_units" else 3
    cmd = FLAGS + ["--crate-type=bin", "--crate-name=app", "-Clto=thin",
                   f"-Ccodegen-units={units}", "-Csave-temps", "-Clink-arg=-Wl,--threads=1",
                   "-Clink-arg=-Wl,--emit-relocs", f"-Clink-arg={archive}",
                   "--extern", f"jem_shim={lib}", *cfg,
                   "-o", folder / "app", src]
    subprocess.run(cmd, cwd=folder, check=True)
    # Only the final application CGUs are passed to the reference checker.
    # The sysroot supplies external Rust helpers through its ordinary library().
    files = sorted(folder.glob("app.app.*.rcgu.o"))
    require(files and all(p.read_bytes()[:4] == b"\x7fELF" for p in files), "app CGUs")
    want = folder / "objects"
    want.mkdir()
    for path in files:
        path.rename(want / path.name)
    return want


def one(values):
    value, = values
    return value


class Objects:
    """The reference checker's symbol lookup on ET_REL and sysroot inputs only."""
    symbol = refs.placer.Placer.symbol

    def __init__(self, folder, library):
        files = sorted(folder.glob("*.o"))
        self.build = refs.placer.Build([p.read_bytes() for p in files], library)
        self.functions = {}
        for unit, obj in enumerate(self.build.objects):
            for names, sec, offset, n in obj.functions():
                for name in names:
                    self.functions[name] = (unit, obj, sec, offset, n)

    def read(self, name):
        unit, obj, sec, start, size = self.functions[name]
        raw, mask = obj.body(sec, start, size)
        items = []
        for at, (kind, ix, add) in sorted(obj.relocations(sec).items()):
            if not start <= at < start+size:
                continue
            symbol, holder, section, value, _, typ = self.symbol(obj, ix)
            if typ == refs.placer.SECTION:
                symbol = one(sorted(names)[0] for names, s, o, _ in holder.functions()
                             if (s, o) == (section, value+add+4))
            delta, meta = refs.compiled(self, obj, ix, add, (obj, sec, start, 0))
            p = at-start
            require(raw[p:p+4] == bytes(4) and add == -4 and delta == 0, "ET_REL field")
            items.append(dict(offset=p, kind=kind, addend=add, name=symbol, compiled=meta))
        require([(f["offset"], 4) for f in items] == list(mask), "complete RELA")
        return dict(unit=unit, symbol=name, raw=raw.hex(), fields=items)

    def find(self, text):
        return one(name for name in self.functions if text in name)

    def graph(self, sizes=SIZES):
        # Follow symbol indices. The guard calls the secondary Record form,
        # while the ordinary cleanup calls B. Both call the same primary Record.
        names = {"wide": self.find("7convert4convNtB4_1R"),
                 "narrow": self.find("7convert4convNtNtB4_8snapshot6Record")}
        for parent, p, key in (("wide", 282, "fold"), ("wide", 339, "reserve"),
                               ("wide", 367, "source"), ("wide", 388, "output"),
                               ("narrow", 465, "body"), ("narrow", 527, "prefix"),
                               ("narrow", 575, "destination"), ("body", 97, "record"),
                               ("prefix", 63, "forward"), ("reserve", 96, "grow")):
            names[key] = one(f["name"] for f in self.read(names[parent])["fields"]
                             if f["offset"] == p)
        lookup = {n: key for key, n in names.items()}
        require(len(lookup) == len(SIZES), "distinct compiler definitions")
        sections = {}
        for key, name in names.items():
            body = self.read(name)
            require(len(bytes.fromhex(body["raw"])) == sizes[key], key)
            for f in body["fields"]:
                f["role"] = lookup.get(f["name"], f["name"])
            sections[key] = body
        return sections


def linked(file, sections):
    """Validate the outgoing edges a second time in the linked Rust probe."""
    with file.open("rb") as f:
        elf = ELFFile(f)
        symbols = elf.get_section_by_name(".symtab")
        text = elf.get_section_by_name(".text")
        rels = elf.get_section_by_name(".rela.text")
        require(elf["e_machine"] == "EM_X86_64" and rels["sh_link"] ==
                elf.get_section_index(".symtab"), "probe ELF")
        by_pc = {r["r_offset"]: r for r in rels.iter_relocations()}
        code = text.data()
        aliases = {}
        count = 0
        for key, section in sections.items():
            sym = one(symbols.get_symbol_by_name(section["symbol"]))
            addr = sym["st_value"]
            start = addr-text["sh_addr"]
            raw = bytes.fromhex(section["raw"])
            require(sym["st_size"] == len(raw), "linked extent")
            body = code[start:start+len(raw)]
            masked = bytearray(body)
            for field in section["fields"]:
                p, k = field["offset"], field["kind"]
                rel = by_pc[addr+p]
                target = symbols.get_symbol(rel["r_info_sym"])
                name = field["name"]
                require(rel["r_info_type"] == k, "retained relocation kind")
                if target["st_info"]["type"] == "STT_SECTION":
                    # lld can retarget a local symbol to its output section.
                    named = one(symbols.get_symbol_by_name(name))
                    require(target["st_shndx"] == named["st_shndx"] and
                            target["st_value"] + rel["r_addend"] == named["st_value"] - 4,
                            f"linked section + offset {key} {p}")
                    target = named
                else:
                    require((rel["r_addend"], target.name) == (-4, name),
                            f"linked {key} {p} {target.name} {name}")
                if name not in ("memcpy", "_Unwind_Resume"):
                    require(target["st_value"] and target["st_shndx"] != "SHN_UNDEF",
                            "unbound internal or allocator symbol")
                if field["role"] in sections:
                    direct = addr+p+4+struct.unpack_from("<i", body, p)[0]
                    require(k == 4 and direct == target["st_value"], "actual direct edge")
                masked[p:p+4] = bytes(4)
                count += 1
            require(masked == raw, "code changed at link")
            aliases[key] = addr
    print("Native link", len(aliases), "symbols,", count, "retained RELA entries")
    print("Probe functions", " ".join(f"{k}={v:#x}" for k, v in sorted(aliases.items())))
    return count


def normalized(sections):
    for row in sections.values():
        row["symbol"] = refs.plain(row["symbol"])
        for f in row["fields"]:
            f["name"] = refs.plain(f["name"])
    return sections


def select(candidates, starts):
    # A plain body lookup cannot separate identical 297-byte specializations.
    selected = []
    for start in starts:
        found = []
        for row in candidates:
            if row["start"] != hex(start):
                continue
            if row["bytes"] == 297 and (("3app1BEBI_" in row["symbol"]) != (start == 0x277fc00)):
                continue
            found.append({k: v for k, v in row.items() if k != "body"})
        if found:
            require(all(f == found[0] for f in found), "compiler alternatives disagree")
            selected.append(dict(found[0], harness="snapshot-reference"))
    return selected


def inspect_case(objects, rows):
    names = {"reserve": "21do_reserve_and_handle", "grow": "11finish_grow",
             "selector": "7convert4conv"}
    info = {}
    for key, fragment in names.items():
        info[key] = sorted(n for name, (_, _, _, _, n) in objects.functions.items()
                           if fragment in name and "13drop_in_place" not in name)
    info["qualified"] = [row["start"] for row in rows
                         if all(f["class"] in refs.SAME for f in row["fields"])]
    info["mismatches"] = [dict(start=row["start"], field=f) for row in rows
                           for f in row["fields"] if f["class"] not in refs.SAME]
    return info


def write_or_compare(file, value, write):
    blob = (json.dumps(value, indent=2, sort_keys=True)+"\n").encode()
    path = HERE / file
    if write:
        path.write_bytes(blob)
    require(path.read_bytes() == blob, file)
    print(sha(blob), file)


def run(archive, write, cases):
    version = subprocess.check_output(TOOL+["-vV"], text=True)
    require("commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
            "host: x86_64-unknown-linux-gnu" in version, "rustc 1.95.0 for x86-64 Linux")
    print(version.rstrip())
    print("Archive", sha(archive.read_bytes()))
    print("Flags", *FLAGS, "-Clto=thin -Ccodegen-units=3 -Csave-temps",
          "-Clink-arg=-Wl,--threads=1 -Clink-arg=-Wl,--emit-relocs")
    library = refs.placer.library()
    first = None
    controls = {}
    starts = [0x22b6070, 0x22b6220, 0x230af10, 0x277fc00, 0x2ee7a10, 0x3d8fc80]
    for case in cases:
        with tempfile.TemporaryDirectory(dir=archive.parent.parent) as temp:
            folder = Path(temp)
            compiled = compile_probe(folder, archive, case)
            objects = Objects(compiled, library)
            print("Build", case, "application object hashes",
                  *(sha(p.read_bytes()) for p in sorted(compiled.glob("*.o"))))
            if case in ("clean", "repeat", "neg_niche", "neg_align"):
                sizes = SIZES if case != "neg_align" else SIZES | {"grow": 206}
                sections = objects.graph(sizes)
                linked(folder / "app", sections)
                for role in ("record", "forward", "body"):
                    row = sections[role]
                    print(role, row["unit"], row["symbol"], "calls", row["fields"][2]["name"])
                sections = normalized(sections)
                if case in ("clean", "repeat"):
                    require(first is None or sections == first, "independent build differs")
                    first = sections
                    write_or_compare("compiler.json", sections, write)
            # Caller destinations in the node are used only by the old audit
            # for comparison. No output here feeds the source graph.
            target = refs.Target()
            rows = select(refs.windows(compiled, target, starts, library), starts)
            for row in rows:
                verify.check(target, row)
            print(case, verify.summary(rows))
            if case in ("clean", "repeat"):
                require(rows == json.loads((HERE / "records.json").read_text()), "reference rows")
            else:
                controls[case] = inspect_case(objects, rows)
                if case in ("neg_niche", "neg_align"):
                    controls[case]["changed"] = sorted(k for k in first if first[k] != sections[k])
                    print(case, "changed definitions", *controls[case]["changed"])
                    if case == "neg_align":
                        controls[case]["growth"] = sections["grow"]
    if controls:
        write_or_compare("source-controls.json", controls, write)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=Path)
    p.add_argument("--write", action="store_true")
    p.add_argument("--quick", action="store_true")
    args = p.parse_args()
    cases = ["clean"] if args.quick else ["clean", "repeat", "neg_small", "neg_align",
                                           "neg_niche", "neg_nofill", "neg_far_caller",
                                           "neg_nousers", "six_units"]
    run(args.archive.resolve(), args.write, cases)
