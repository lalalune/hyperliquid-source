"""Build two isolated variations of the locked jsonrpsee server harnesses and read rustc objects."""
import os
from pathlib import Path
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
TRIPLE = "x86_64-unknown-linux-gnu"
SOURCE = {
    "hash": ("RE-011-i3922-jsonrpsee-server-glue", "app-*.evm_rpc_probe-*.rcgu.o.rcgu.o"),
    "fees": ("RE-001-node115-method-response", "rpc-*.rpc-*.rcgu.o.rcgu.o"),
}
METHOD = "_ZN14jsonrpsee_core6server15method_response14MethodResponse8response17h"
PATH = "jsonrpsee-core-0.26.1/src/server/method_response.rs"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def prepare(root, key):
    source = root / key
    shutil.copytree(HERE.parent / SOURCE[key][0] / "harness", source,
                    ignore=shutil.ignore_patterns("target"))
    subprocess.run(["patch", "-s", "-p1", "-i", str(HERE / (key + ".patch"))], cwd=source, check=True)
    return source


def build(root, key):
    source = prepare(root, key)
    target = root / (key + "-target")
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(target))
    for name in ("RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(name, None)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    if key == "hash":
        cmd.extend(["--target", TRIPLE])
        env["RUSTFLAGS"] = "-C save-temps"
        output = target / TRIPLE
    else:
        env.update(RUSTC_WRAPPER=str(HERE.parent / "RE-001-node115-unit-sweep/units.sh"),
                   SWEEP_UNITS="4")
        output = target
    subprocess.run(cmd, cwd=source, env=env, check=True)
    return output / "release/deps"


def relocs(elf, section):
    rela = elf.get_section_by_name(".rela" + section.name)
    if rela is None:
        return
    table = elf.get_section(rela["sh_link"])
    for entry in rela.iter_relocations():
        symbol = table.get_symbol(entry["r_info_sym"])
        yield entry, symbol, symbol.name or elf.get_section(symbol["st_shndx"]).name


def datum(elf, symbol, function):
    """Resolve local PC32 references. Rust Location paths are compared from the crate directory."""
    section = elf.get_section(symbol["st_shndx"])
    raw = section.data()
    refs = list(relocs(elf, section))
    if section.name == ".rodata." + function:
        check(len(raw) == 32 and raw == bytes(32) and len(refs) == 8, "switch extent")
        offsets = []
        for i, (r, _, label) in enumerate(refs):
            check(r["r_info_type"] == 2 and r["r_offset"] == 4 * i
                  and label.removeprefix(".text.") == function, "switch entry")
            offsets.append(r["r_addend"] - 4 * i)
        return {"branches": offsets}
    if section.name.startswith(".rodata"):
        begin = symbol["st_value"]
        value = raw[begin:begin + (symbol["st_size"] or len(raw))]
        check(not refs and value, "literal")
        return {"literal": value.hex()}
    check(section.name.startswith(".data.rel.ro") and not symbol["st_value"], "read-only object")
    if len(raw) == 24:
        (r, inner, _), = refs
        check(r["r_info_type"] == 1 and r["r_offset"] == 0, "panic path relocation")
        _, size, line, column = struct.unpack("<QQII", raw)
        offset = inner["st_value"] + r["r_addend"]
        path = elf.get_section(inner["st_shndx"]).data()[offset:offset + size]
        check(path.endswith(PATH.encode()), "panic source path")
        return {"location": [PATH, line, column]}
    check(len(raw) == 32 and all(r["r_info_type"] == 1 and not r["r_addend"] for r, _, _ in refs),
          "vtable")
    return {"vtable": raw.hex(), "slots": [r["r_offset"] for r, _, _ in refs]}


def hash_method(paths):
    """Use the B256 register_method closure, not an arbitrary equal-length instantiation."""
    from elftools.elf.elffile import ELFFile

    found = []
    for path in paths:
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sec in elf.iter_sections():
                if (not sec.name.startswith(".text.") or "15register_method" not in sec.name
                        or sec["sh_size"] != 3109):
                    continue
                for r, _, name in relocs(elf, sec):
                    candidate = name.removeprefix(".text.")
                    if candidate.startswith(METHOD) and r["r_offset"] == 2131:
                        found.append(candidate)
    result, = found
    return result


def extract(deps, key):
    from elftools.elf.elffile import ELFFile

    paths = sorted(deps.glob(SOURCE[key][1]))
    name = hash_method(paths) if key == "hash" else None
    selected = []
    for path in paths:
        with path.open("rb") as f:
            elf = ELFFile(f)
            check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym.name.startswith(METHOD):
                    continue
                if name and sym.name != name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                refs = list(relocs(elf, sec))
                if key == "fees" and not any("ResponsePayload$LT$alloy_rpc_types_eth..fee..FeeHistory" in n
                                             for _, _, n in refs):
                    continue
                check(sec.name == ".text." + sym.name and sym["st_value"] == 0
                      and sym["st_size"] == sec["sh_size"], "whole function")
                fields, symbols, constants = [], [], {}
                for r, ref, label in refs:
                    offset, kind = r["r_offset"], r["r_info_type"]
                    fields.append(dict(offset=offset, width=4, type=kind, addend=r["r_addend"]))
                    symbols.append(label)
                    if kind == 2:
                        constants[str(offset)] = datum(elf, ref, sym.name)
                lsda = elf.get_section_by_name(".gcc_except_table." + sym.name)
                selected.append((sec.data(), dict(symbol=sym.name, relocations=fields, symbols=symbols,
                                                  data=constants, lsda=lsda.data().hex())))
    check(len(selected) == 1, f"{key}: expected one typed response, got {len(selected)}")
    return selected[0]
