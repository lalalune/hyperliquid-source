"""Compile an unlinked Rust library and follow filter's tail call to Vec::retain."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
RULES = {
    50: (2, -4, "6retain17h"), 78: (4, -4, "6member17h"),
    235: (9, -4, "5touch17h"), 248: (4, -4, "drop_in_place$LT$filter..Message"),
    279: (9, -4, "memcpy"), 350: (2, 32, "6retain17h"),
    474: (4, -4, "6member17h"), 488: (2, 20, "10BUILD_MODE17h"),
    505: (4, -4, "drop_in_place$LT$filter..Message"), 517: (2, -4, "10BUILD_MODE17h"),
    539: (2, 20, "10BUILD_MODE17h"), 556: (2, -4, "anon."),
    563: (2, -4, "anon."), 569: (9, -4, "4Once4call"),
    646: (9, -4, "memmove"), 666: (4, -4, "_Unwind_Resume"),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def extract(obj, section, start, size):
    require(start == 0 and size == len(obj.section(section)) == 670, "compiler extent")
    fields = []
    tables = []
    names = {}
    for offset, (kind, i, addend) in sorted(obj.relocations(section).items()):
        name, _, index, delta, _ = obj.syms[i]
        symbol = obj.text(name) or obj.section_name(index)
        k, a, fragment = RULES[offset]
        require((kind, addend) == (k, a) and fragment in symbol, "compiler role")
        fields.append(dict(offset=offset, kind=kind, addend=addend))
        names[offset] = symbol
        if offset not in (50, 350):
            continue
        require(obj.section_name(index).startswith(".rodata."), "switch section")
        table = delta + addend + 4
        cells = obj.relocations(index)
        require(set(cells) == set(range(0, 72, 4)) and obj.section(index) == bytes(72),
                "switch placeholders")
        offsets = []
        for col in range(9):
            k, idx, relative = cells[table + col*4]
            _, _, target, at, _ = obj.syms[idx]
            dest = at + relative - col*4
            require(k == 2 and target == section and 0 <= dest < size, "switch destination")
            offsets.append(dest)
        tables.append(dict(reference=offset, table_offset=table, offsets=offsets))
    require(list(names) == list(RULES), "all fields")
    for group in ((50, 350), (78, 474), (248, 505), (488, 517, 539)):
        require(len({names[i] for i in group}) == 1, "shared role")
    require(names[556] != names[563], "distinct data references")
    frame = json.loads(json.dumps(obj.frame(section, start), default=bytes.hex))
    return bytes(obj.section(section)), dict(fields=fields, tables=tables, frame=frame)


def read(objects):
    funcs = {}
    for obj in objects:
        for names, section, pos, size in obj.functions():
            for name in names:
                funcs.setdefault(name, []).append((obj, section, pos, size))
    entry, = [name for name in funcs if "6filter6filter17h" in name]
    (obj, sec, pos, size), = funcs[entry]
    require(pos == 0 and size == 5 and obj.section(sec) == b"\xe9" + bytes(4), "wrapper")
    kind, i, addend = obj.relocations(sec)[1]
    name, _, index, _, _ = obj.syms[i]
    role = (obj.text(name) or obj.section_name(index)).removeprefix(".text.")
    require((kind, addend) == (4, -4) and "6retain17h" in role, "retain tail call")
    (obj, sec, pos, size), = funcs[role]
    return extract(obj, sec, pos, size)


def compile_object(uc):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        for name in ("mode.rs", "filter.rs"):
            shutil.copyfile(HERE / name, work / name)
        flags = RUST + ["--target=x86_64-unknown-linux-gnu"]
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=support", "-Ccodegen-units=4",
                                 "-Cembed-bitcode=yes", "-o", "libmode.rlib", "mode.rs"],
                       cwd=work, check=True)
        subprocess.run(flags + ["--crate-name=filter", "--crate-type=staticlib", "-Ccodegen-units=16",
                                 "-Cembed-bitcode=yes", "-Clto=thin", "-Csave-temps",
                                 "-Cllvm-args=--inline-threshold=225", "--extern", "support=libmode.rlib",
                                 "--remap-path-prefix=" + temp + "=/probe", "filter.rs"],
                       cwd=work, check=True)
        return read([uc.Object(p.read_bytes()) for p in work.glob("*.o") if ".filter." in p.name])


def compile_test():
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        subprocess.run(RUST + ["--crate-type=rlib", "--crate-name=support", "-o", "libmode.rlib",
                                str(HERE / "mode.rs")], cwd=work, check=True)
        subprocess.run(RUST + ["--test", str(HERE/"filter.rs"), "--extern", "support=libmode.rlib",
                                "-o", "synthetic"], cwd=work, check=True)
        subprocess.run([str(work / "synthetic"), "--test-threads=1"], check=True)
