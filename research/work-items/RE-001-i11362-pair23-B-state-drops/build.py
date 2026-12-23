"""MIT. Build just the state-drop probe as Linux x86-64 relocatable objects."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PROBE = Path("research/work-items/RE-002-node115-perpdex-owner-drop/probe")
FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
         "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "symbol-mangling-version=v0",
         "--cap-lints", "allow"]


def partial_link(args):
    # Request the full ThinLTO pipeline, including the allocator. Keep only
    # a relocatable link of rustc's objects, with external symbols unresolved.
    objects = [x for x in args if x.endswith(".rcgu.o")]
    assert objects
    output = args[args.index("-o") + 1]
    os.execv(os.environ["PROBE_LLD"], ["rust-lld", "-flavor", "gnu", "-r", "-o", output, *objects])


def extract(o):
    with o.open("rb") as stream:
        e = ELFFile(stream)
        assert e["e_type"] == "ET_REL" and e["e_machine"] == "EM_X86_64"
        syms = e.get_section_by_name(".symtab")
        for s in syms.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or "3ptr13drop_in_place" not in s.name:
                continue
            if "5Outer" not in s.name or "3F13" not in s.name or "2Gs" not in s.name:
                continue
            sec = e.get_section(s["st_shndx"])
            assert s["st_value"] == 0 and s["st_size"] == sec.data_size
            fields = []
            for r in e.get_section_by_name(".rela" + sec.name).iter_relocations():
                symbol = syms.get_symbol(r["r_info_sym"])
                fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], symbol.name])
            yield {"symbol": s.name, "bytes": sec.data().hex(), "fields": fields}


def build():
    host = subprocess.check_output(FLAGS[:2] + ["-vV"], text=True)
    assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in host
    triple = next(l.split()[1] for l in host.splitlines() if l.startswith("host:"))
    root = Path(subprocess.check_output(FLAGS[:2] + ["--print", "sysroot"], text=True).strip())
    linker = root / "lib/rustlib" / triple / "bin/rust-lld"
    text = (PROBE / "main.rs").read_text()
    old = ("#[no_mangle] #[used]\n"
           "pub static N115_KEEP_3007980: unsafe fn(*mut Outer<F13g, Gs>) = "
           "std::ptr::drop_in_place::<Outer<F13g, Gs>>;")
    assert text.count(old) == 1
    source = text.replace(old, (HERE / "specialization.rs").read_text())
    with tempfile.TemporaryDirectory(prefix="large-state-") as name:
        out = Path(name)
        driver = out / "partial"
        driver.write_text("#!/bin/sh\nexec \"$PROBE_PY\" -B \"$PROBE_FILE\" --partial \"$@\"\n")
        driver.chmod(0o700)
        env = {**os.environ, "PROBE_PY": sys.executable, "PROBE_FILE": str(HERE / "build.py"),
               "PROBE_LLD": str(linker)}
        (out / "outer.rs").write_text(source)
        dep = out / "libdep.rlib"
        subprocess.run(FLAGS + ["--crate-type=rlib", "--crate-name=dep", "-C", "codegen-units=1",
                                "-o", dep, PROBE / "dep.rs"], check=True)
        subprocess.run(FLAGS + ["--crate-type=bin", "--crate-name=app", "-C", "codegen-units=16",
                                "-C", "lto=thin", "-C", "save-temps=yes", "-C", f"linker={driver}",
                                "--extern", f"dep={dep}", "--out-dir", out, out / "outer.rs"], check=True, env=env)
        with (out / "app").open("rb") as linked:
            assert ELFFile(linked)["e_type"] == "ET_REL"
        [result] = [r for o in out.glob("app.app.*.rcgu.o") for r in extract(o)]
        result["source_sha256"] = hashlib.sha256(source.encode()).hexdigest()
        print("ThinLTO", result["symbol"], len(result["bytes"]) // 2, "bytes", len(result["fields"]), "fields")
        return result


if __name__ == "__main__":
    if sys.argv[1:2] == ["--partial"]:
        partial_link(sys.argv[2:])
    assert __debug__ and sys.argv[1:] in ([], ["--record"])
    first = build()
    assert first == build()
    output = json.dumps(first, indent=1) + "\n"
    filename = HERE / "compiled.json"
    if sys.argv[1:]:
        filename.write_text(output)
    assert filename.read_text() == output
    print("Two isolated builds agree on source, symbol, full body and relocation rows.")
