"""Negative source-shape controls for RE-009-i3910-evm-hub-owners (rebuilds, never runs a target).

Each controls/<name>.rs replaces the production module in an otherwise identical harness link.
For both credited functions the script reports the linked size and the byte differences outside
the linker-emitted .rela.text fields, and whether every GOT/direct destination still has the
target role (checked by verify.check_fields).
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("evm_hub_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def harness(name, module, work):
    crate = work / name
    shutil.rmtree(crate, ignore_errors=True)
    crate.mkdir(parents=True)
    toml = (HERE / "Cargo.toml").read_text()
    toml = re.sub(r'path = "\.\./\.\./\.\./', f'path = "{ROOT}/', toml)
    toml = toml.replace('path = "owner"', f'path = "{HERE}/owner"')
    (crate / "Cargo.toml").write_text(toml)
    shutil.copy(HERE / "Cargo.lock", crate / "Cargo.lock")
    shutil.copy(HERE / "main.rs", crate / "main.rs")
    lib = (HERE / "lib.rs").read_text()
    lib = re.sub(r'#\[path = "[^"]+"\]', f'#[path = "{module}"]', lib)
    (crate / "lib.rs").write_text(lib)
    return crate


def build(crate, target_dir):
    env = dict(os.environ, CC="gcc-13", RUSTFLAGS="-C link-arg=-Wl,--emit-relocs")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q",
                    "--manifest-path", str(crate / "Cargo.toml"), "--target-dir", str(target_dir), "-j", "6"],
                   check=True, env=env, stderr=subprocess.DEVNULL)
    return target_dir / "release/evm-hub-owners"


def measure(node, elf):
    src = v.Image(elf.read_bytes())
    syms = src.elf.get_section_by_name(".symtab")
    rels = list(src.elf.get_section_by_name(".rela.text").iter_relocations())
    out = []
    for va, token, pick in [(v.HUB, "14EvmDirectories7acquire", None), (v.VEC, "SpecFromIter", "OwnedDbDir")]:
        cands = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and token in s.name]
        if pick:
            # The vector collector whose relocations reach OwnedDbDir::new.
            cands = [s for s in cands if any(
                s["st_value"] <= r["r_offset"] < s["st_value"] + s["st_size"]
                and pick in syms.get_symbol(r["r_info_sym"]).name for r in rels)]
        s, = cands
        a, n = s["st_value"], s["st_size"]
        want = node.ends[va] - va
        if n != want:
            out.append(f"{va:#x}: {n} B (target {want} B), not comparable")
            continue
        body, target = src.read(a, n), node.read(va, n)
        offs = sorted(r["r_offset"] - a for r in rels if a <= r["r_offset"] < a + n)
        mask = {o + i for o in offs for i in range(4)}
        outside = [i for i in range(n) if body[i] != target[i] and i not in mask]
        roles = "n/a"
        if not outside:
            row = dict(start=va, source_va=a, relocations=[
                dict(offset=o, type=t, symbol=syms.get_symbol(r["r_info_sym"]).name,
                     target_operand=op, target_destination=dst)
                for o, r, (op, dst, _, t) in zip(offs, sorted((r for r in rels if a <= r["r_offset"] < a + n),
                                                              key=lambda r: r["r_offset"]), v.BINDINGS[va])])
            for f in row["relocations"]:
                f["source_operand"] = v.dest(body, a, f["offset"])
            try:
                v.check_fields(node, row, body, target)
                roles = "all destinations keep the target role"
            except ValueError as e:
                roles = f"binding check fails: {e}"
        out.append(f"{va:#x}: {n} B, {len(outside)} bytes differ outside {len(offs)} relocation fields; {roles}")
    return out


def main():
    work = ROOT / "work/storage-evm/controls"
    node = v.target()
    variants = [("production", ROOT / "src/node115-db/src/owned_db_home/evm_directories.rs")]
    variants += [(p.stem, p) for p in sorted((HERE / "controls").glob("*.rs"))]
    for name, module in variants:
        elf = build(harness(name, module, work), work / "target")
        print(f"== {name}")
        for line in measure(node, elf):
            print("  " + line)


if __name__ == "__main__":
    sys.exit(main())
