"""MIT. Stage only the archived #3916 fixture and the new setter fragment."""
import difflib
import hashlib
import importlib.util
import io
import os
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i3919-step2-b"
PRIOR = HERE.parent / "RE-007-i3916-outcome-description-setter"
SUPPORT = HERE.parent / "RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"
VENDOR = ROOT / "src/node115-risk-spot-hold-release/vendor"
SYMBOLS = ("set_outcome_description", "set_question_description")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def reader():
    path = PRIOR / "verify.py"
    assert sha(path.read_bytes()) == "cbfb98a2baa2da05efe6b2137715a8f9bf6b998bcb02f6ff2a0c60d65a220871"
    spec = importlib.util.spec_from_file_location("setter_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Use the authenticated historical probe's path for exact Location checks.
REMAP = reader().REMAP


def stage(tmp):
    hashes = {}
    for source in sorted((PRIOR / "probe").rglob("*")):
        if source.is_file():
            data = source.read_text(encoding="utf-8")
            hashes[str(source.relative_to(ROOT))] = sha(data.encode())
            out = tmp / source.relative_to(PRIOR)
            out.parent.mkdir(parents=True, exist_ok=True)
            if out == tmp / "probe/Cargo.toml":
                data = data.replace("../../../../src/", f"{ROOT}/src/")
            if out == tmp / "probe/base/src/lib.rs":
                data = data.replace("../../../../RE-", f"{HERE.parent}/RE-")
            out.write_text(data, encoding="utf-8")
    hashes[str(SUPPORT.relative_to(ROOT))] = sha(SUPPORT.read_bytes())
    for name in ("indexmap-2.10.0", "hashbrown-0.15.4", "equivalent-1.0.2"):
        crate = VENDOR / name
        files = [crate / "Cargo.toml", *sorted((crate / "src").rglob("*.rs"))]
        hashes[name] = sha("".join(f"{sha(f.read_bytes())}  {f.relative_to(crate)}\n" for f in files).encode())
    source = tmp / "probe/exch/src/lib.rs"
    old = source.read_text(encoding="utf-8")
    head = old[:old.index("const MAX_TEXT")]
    tail = old[old.index("#[unsafe(no_mangle)]\npub fn has_question"):]
    edited = head + (HERE / "setters.rs").read_text(encoding="utf-8") + "\n" + tail
    hashes["assembled_lib.rs"] = sha(edited.encode())
    path = str((PRIOR / "probe/exch/src/lib.rs").relative_to(ROOT))
    patch = difflib.unified_diff(old.splitlines(True), edited.splitlines(True), "a/" + path, "b/" + path)
    (WORK / "proposed.patch").write_text("".join(patch), encoding="utf-8")
    # The native cases omit only the allocator fixture and unrelated exports.
    model = head.replace("extern crate base;\n", "") + (HERE / "setters.rs").read_text(encoding="utf-8")
    model += (HERE / "cases.rs").read_text(encoding="utf-8")
    (tmp / "model.rs").write_text(model, encoding="utf-8")
    hashes["model.rs"] = sha(model.encode())
    return hashes, source, edited


def extract(deps):
    prior = reader()
    objects = []
    for path in sorted(deps.glob("exch.exch.*-cgu.*.rcgu.o")):
        blob = path.read_bytes()
        if blob[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(blob))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name.startswith("anon.") and sym["st_shndx"] != "SHN_UNDEF":
                prior.DEFINED[sym.name] = (elf, sym)
        objects.append((path, elf))
    selected = {}
    for path, elf in objects:
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in SYMBOLS or sym["st_shndx"] == "SHN_UNDEF":
                continue
            assert sym.name not in selected and sym["st_info"]["type"] == "STT_FUNC"
            section = elf.get_section(sym["st_shndx"])
            assert sym["st_value"] == 0 and sym["st_size"] == section["sh_size"]
            code, edges = prior.extract(elf, sym)
            rela = elf.get_section_by_name(".rela" + section.name)
            symbols = elf.get_section(rela["sh_link"])
            names = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name for r in rela.iter_relocations()}
            assert len(names) == len(edges) == rela.num_relocations() == 9
            fields = [dict(offset=o, width=4, kind=k, addend=a, symbol=names[o],
                           role=n, data_hex=data.hex()) for o, k, a, n, data in edges]
            selected[sym.name] = dict(raw=code.hex(), relocations=fields, section=section.name,
                                      object=path.name, rela_hex=rela.data().hex())
    assert set(selected) == set(SYMBOLS)
    return selected


def builds(tmp):
    hashes, source, edited = stage(tmp)
    env = dict(os.environ, TMPDIR=str(tmp), CARGO_HOME=str(WORK / "home"),
               CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="1",
               RUSTFLAGS=f"-Csymbol-mangling-version=v0 -Csave-temps --remap-path-prefix={VENDOR}/indexmap-2.10.0={REMAP}")
    for name in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(name, None)
    cmd = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j1"]
    print(" ".join(cmd), "ThinLTO, 16 CGUs, overflow checks, opt-level 3", flush=True)
    results = []
    for label, folder in (("baseline", "a"), ("revision A", "a"), ("revision B", "b")):
        if label == "revision A":
            source.write_text(edited, encoding="utf-8")
        dest = tmp / folder
        env["CARGO_TARGET_DIR"] = str(dest)
        subprocess.run(cmd, cwd=tmp / "probe", env=env, check=True)
        deps = dest / "release/deps"
        built = extract(deps)
        print(label, *(f"{name} {sha(bytes.fromhex(built[name]['raw']))}" for name in SYMBOLS), flush=True)
        results.append(built)
    assert results[1] == results[2], "unstable STT_FUNC, symbol, data or RELA"
    rlib, = deps.glob("libindexmap-*.rlib")
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=2", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=thin", "-L", f"dependency={deps}", "--extern",
           f"indexmap={rlib}", "model.rs", "-o", "model"]
    subprocess.run(cmd, cwd=tmp, env=env, check=True)
    return hashes, results[0], results[1]


def unwind_inputs(obj, symbol):
    """Use the text relocation to select the function's zPLR FDE."""
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    rel = elf.get_section_by_name(".rela.eh_frame")
    syms = elf.get_section(rel["sh_link"])
    records = {}
    for r in rel.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = elf.get_section(s["st_shndx"]).name if s["st_info"]["type"] == "STT_SECTION" else s.name
        records[r["r_offset"]] = (name, r["r_info_type"], r["r_addend"])
    raw = elf.get_section_by_name(".eh_frame").data()

    def word(at):
        return int.from_bytes(raw[at:at + 4], "little")

    pos, = [a - 8 for a, v in records.items() if v == (".text." + symbol, 2, 0)]
    cie = pos + 4 - word(pos + 4)
    lsda = ".gcc_except_table." + symbol
    assert records[pos + 17] == (lsda, 2, 0)
    assert records[cie + 19] == ("DW.ref.rust_eh_personality", 2, 0)
    assert (word(pos), word(cie)) == (68, 28)
    return dict(fde=raw[pos:pos + 72].hex(), cie=raw[cie:cie + 32].hex(),
                lsda=elf.get_section_by_name(lsda).data().hex())
