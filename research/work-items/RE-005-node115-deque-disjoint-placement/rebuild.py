"""Offline source witness for RE-005. No access to either captured binary."""
import hashlib
import json
from pathlib import Path
from struct import pack
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PREVIOUS = Path("research/work-items/RE-005-ser-a-deque-size")
WRITE = Path("z_forks/bincode-fork/src/enc/write.rs")
COMPILER = "rustc 1.95.0 (59807616e 2026-04-14)"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def relocations(obj, section):
    table = obj.get_section_by_name(".symtab")
    rel = obj.get_section_by_name(".rela" + section.name)
    check(rel["sh_info"] == obj.get_section_index(section.name), "relocation section")
    return [dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                 symbol=table.get_symbol(r["r_info_sym"]).name)
            for r in rel.iter_relocations()]


def extract(folder):
    result = {}
    for path in sorted(folder.glob("record.record.*.rcgu.o")):
        with path.open("rb") as f:
            obj = ELFFile(f)
            check(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler ELF")
            for name in ("measure_first", "measure_second"):
                sec = obj.get_section_by_name(".text." + name)
                if sec is None:
                    continue
                check(name not in result, "duplicate function")
                fn, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
                check(fn["st_value"] == 0 and fn["st_size"] == sec.data_size, "function extent")
                result[name] = dict(object=path.name, body=sec.data().hex(),
                                    relocations=relocations(obj, sec))
    first, second = result["measure_first"], result["measure_second"]
    check(first["object"] == second["object"], "same object")
    roles = [r["symbol"] for r in second["relocations"]]
    check(roles == [r["symbol"] for r in first["relocations"]], "common symbol sequence")
    # Verify that the anonymous symbol actually names this source Location.
    found = []
    for path in sorted(folder.glob("record.record.*.rcgu.o")):
        with path.open("rb") as f:
            obj = ELFFile(f)
            for idx in (0, 1):
                if obj.get_section_by_name(".text." + roles[idx]) is not None:
                    found.append(roles[idx])
            location = obj.get_section_by_name(".data.rel.ro." + roles[3])
            if location is None:
                continue
            pointer, = relocations(obj, location)
            check((pointer["offset"], pointer["kind"], pointer["addend"]) == (0, 1, 0), "path reference")
            file, = obj.get_section_by_name(".symtab").get_symbol_by_name(pointer["symbol"])
            check(obj.get_section(file["st_shndx"]).data()[file["st_value"]:][:37] == WRITE.as_posix().encode()
                  and location.data() == pack("<QQII", 0, 37, 78, 9), "compiler Location")
            found.append(roles[3])
    check(sorted(found) == sorted([roles[0], roles[1], roles[3]]), "object definitions")
    return result


def build():
    rust = ["rustup", "run", "1.95.0", "rustc"]
    check(subprocess.check_output(rust + ["-V"], text=True).strip() == COMPILER, "compiler")
    rust += ["--target", "x86_64-unknown-linux-gnu", "--edition=2021", "-Copt-level=3",
             "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0"]
    harness = PREVIOUS / "harness"
    check(sha((harness / WRITE).read_bytes()) ==
          "45f2db4b2c0a381635a19c2e161fd1d2764d854f162a096f2efaffb3f41bcdd4", "model hash")
    with tempfile.TemporaryDirectory() as temp:
        out = Path(temp)
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=size_model", "-Cembed-bitcode=yes",
                               "-Ccodegen-units=1", str(WRITE), "-o", str(out / "libsize_model.rlib")],
                       cwd=harness, check=True)
        result = {}
        for name, flags in (("default", []), ("sink", ["-Cpasses=sink"])):
            (out / name).mkdir()
            subprocess.run(rust + flags + ["--crate-type=bin", "--crate-name=record", "-Clto=thin",
                           "-Ccodegen-units=6", "-Csave-temps", "--extern", "size_model=libsize_model.rlib",
                           "--emit=obj", "--out-dir", name, str(HERE / "record.rs")], cwd=out, check=True)
            result[name] = extract(out / name)
        return result


if __name__ == "__main__":
    print(json.dumps(build(), indent=2, sort_keys=True))
