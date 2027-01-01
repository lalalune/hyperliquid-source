"""Build only the isolated, locked callback probe. Do not run the captured image."""
import hashlib
import json
import os
import re
import sys
import subprocess

from elftools.elf.elffile import ELFFile
from prepare import BASE, HARNESS, PACKET, RESERVE, ROOT, WORK, prepare

sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object

DEPS = WORK / "out/release/deps"
VECTORS = PACKET.parent / "RE-004-bole-user-reply-115/rust-vectors.tsv"
FLAGS = ["--manifest-path", "test/harness/Cargo.toml", "--offline", "--locked", "--release", "-j1"]
# Keep the workspace compiler wrapper and the actual source identical between trials.
# Only pre-link compilation of the store crate changes.
WRAPPER = """#!/bin/sh
if [ "$2" = "--crate-name" ] && [ "$3" = "balances" ] && [ "$STORE_UNWIND" = "1" ]; then
    exec "$@" -Cllvm-args=-disable-nounwind-inference
fi
exec "$@"
"""


def sha(b):
    return hashlib.sha256(b).hexdigest()


def inputs():
    paths = [BASE / x for x in ("Cargo.lock", "Cargo.toml", "src/main.rs", "balances/src/lib.rs",
                                "state/src/lib.rs", "vendor/alloy-sol-types-1.6.1/Cargo.toml")]
    paths += [RESERVE / x for x in ("bole/src/lib.rs", "errors/src/lib.rs", "src/main.rs")]
    paths += [VECTORS] + sorted(PACKET.glob("*.rs"))
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}


def extract(obj):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        candidates = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                      and s["st_size"] and "16lending_position17h" in s.name]
        if not candidates:
            return None
        func, = candidates
        section = elf.get_section(func["st_shndx"])
        text = section.data()
        assert section.name == ".text." + func.name and not func["st_value"] and len(text) == func["st_size"]
        rel = elf.get_section_by_name(".rela" + section.name)
        assert rel["sh_info"] == func["st_shndx"]
        fields = []
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], name])
        lsda = elf.get_section_by_name(".gcc_except_table." + func.name)
        assert elf.get_section_by_name(".rela" + lsda.name) is None
        frame = Object(obj.read_bytes()).frame(func["st_shndx"], 0)
        assert frame["range"] == len(text) and frame["personality"] == "rust_eh_personality"
        assert frame["lsda"] and lsda.data().startswith(frame["lsda"])
        return text, lsda.data(), fields, func.name, frame["cfa"].hex()


def ring_objects(paths, fields):
    wanted = {row[-1] for row in fields if "binary_search_by" in row[-1]}
    assert len(wanted) == 2
    found = {}
    for obj in paths:
        if b"binary_search_by" not in obj.read_bytes():
            continue
        with obj.open("rb") as f:
            elf = ELFFile(f)
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if s.name not in wanted or not s["st_size"]:
                    continue
                sec = elf.get_section(s["st_shndx"])
                assert s.name not in found and not s["st_value"] and s["st_size"] == len(sec.data())
                assert elf.get_section_by_name(".rela" + sec.name) is None
                found[s.name] = sec.data()
    assert set(found) == wanted
    return found


def run(store_unwind, driver=False):
    prepare(driver)
    (WORK / "local").mkdir(exist_ok=True)
    wrapper = WORK / "attrs.sh"
    wrapper.write_text(WRAPPER)
    wrapper.chmod(0o755)
    env = dict(os.environ, CARGO_HOME=str(WORK / "local"), TMPDIR=str(WORK / "local"),
               CARGO_TARGET_DIR=str(WORK / "out"), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1",
               RUSTC_WORKSPACE_WRAPPER=str(wrapper), STORE_UNWIND=str(int(store_unwind)),
               JEMALLOC_OVERRIDE="/usr/lib/libjemalloc.so", RUSTFLAGS="-A warnings")
    for key in ["CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER"]:
        env.pop(key, None)
    command = ["cargo", "+1.95.0", "build" if driver else "rustc", *FLAGS, "--quiet"]
    if not driver:
        command += ["--", "-Csave-temps"]
    print("STORE_UNWIND=" + env["STORE_UNWIND"], *command, flush=True)
    # The generated balances, state and main sources are rewritten for every trial.
    # Require a newly emitted function object even on a warm Cargo build.
    before = {p: p.stat().st_mtime_ns for p in sorted(DEPS.glob("evm_identity_batch_6-*.o"))}
    subprocess.run(command, cwd=WORK, env=env, check=True)
    if driver:
        with VECTORS.open("rb") as f:
            return subprocess.check_output([WORK / "out/release/evm_identity_batch_6"],
                                           stdin=f, cwd=WORK, env=env, text=True)
    selected = []
    for p in sorted(DEPS.glob("evm_identity_batch_6-*.evm_identity_batch_6.*.rcgu.o")):
        if p.stat().st_mtime_ns != before.get(p):
            result = extract(p)
            if result:
                selected.append((p, result))
    (obj, (text, lsda, fields, name, cfa)), = selected
    prefix = obj.name.split(".")[0]
    rings = ring_objects(list(sorted(DEPS.glob(prefix + ".*.o"))), fields)
    bitcode = obj.with_suffix(".thin-lto-after-pm.bc")
    ir = subprocess.check_output(["llvm-dis", bitcode, "-o", "-"], text=True)
    reserve, = [s for s, b in rings.items() if len(b) == 308]
    decl, = [s for s in ir.splitlines() if s.startswith("declare ") and reserve in s]
    group = re.search(r"#(\d+)", decl)[1]
    attrs, = [s for s in ir.splitlines() if s.startswith("attributes #" + group + " = ")]
    generated = {str(p.relative_to(HARNESS)): sha(p.read_bytes()) for p in sorted(HARNESS.rglob("*"))
                 if p.is_file() and "vendor" not in p.parts}
    print(f"  FUNC={len(text)} LSDA={len(lsda)} fields={len(fields)} reserve_nounwind={'nounwind' in attrs}")
    return dict(cfa=cfa, text=text.hex(), lsda=lsda.hex(), fields=fields, name=name, rings={s:b.hex() for s,b in rings.items()},
                body_sha256=sha(text), object_sha256=sha(obj.read_bytes()), inputs=generated, decl=decl, attrs=attrs)


def build():
    print("input", json.dumps(inputs(), sort_keys=True))
    base = run(False)
    candidate = run(True)
    repeated = run(True)
    assert candidate == repeated
    assert base["inputs"] == candidate["inputs"]
    result = run(True, driver=True)
    print(result, end="")
    return dict(normal=base, candidate=candidate, driver=result)
