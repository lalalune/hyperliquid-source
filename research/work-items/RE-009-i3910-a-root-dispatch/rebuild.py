"""Rebuild the storage root worker, retain only the unmodified linked Rust body."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import map_root as m

spec = importlib.util.spec_from_file_location(
    "vector_elf", m.HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
SHARD = m.ROOT / "research/byte-windows/storage-a-root-dispatch.json"
START = 0x26E1660


def verify_body(body, native):
    m.check(len(body) == len(native) == 394 and body == native, "worker body")
    # The only two call instructions use a descriptor in r14.
    for site, displacement in ((0x26E16FA, 24), (0x26E1720, 32)):
        pos = site - START
        m.check(body[pos:pos+4] == bytes([0x41, 0xff, 0x56, displacement]), "method slot")


OUT = m.ROOT / "work/storage-a/snapshot-vectors"


def compile_worker(directory, name):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", directory / "Cargo.toml", "--target-dir", OUT,
                    "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=m.ROOT, check=True)
    src = v.Image(OUT / "release" / name)
    symbols = (src.symbol(i) for i in range(src.sections[".symtab"]["size"] // 24))
    (symbol, addr, size, _), = [s for s in symbols if s[3] == 2 and
                               "rayon4iter8plumbing6Folder12consume_iter" in s[0]]
    m.check(src.frames[addr]["end"] == addr + size, "Rust FDE")
    m.check(not any(addr <= site < addr + size for site, _, _ in src.relas(".rela.text")),
            "unexpected relocation")
    return symbol, addr, src.read(".text", addr, size)


def loop_control():
    # Keep the negative experiment out of the evidence tree and Cargo package.
    with tempfile.TemporaryDirectory(dir=OUT.parent) as tmp:
        base = Path(tmp)
        for file in ("Cargo.toml", "Cargo.lock", "probe.rs"):
            data = (m.HERE / file).read_text(encoding="utf-8").replace(
                '[[bin]]\nname = "snapshot-dispatch"', '[[bin]]\nname = "loop-control"'
            ).replace("../../../src/node115-db/src/root_dispatch.rs", "root_dispatch.rs")
            (base / file).write_text(data, encoding="utf-8")
        module = (m.ROOT / "src/node115-db/src/root_dispatch.rs").read_text(encoding="utf-8")
        start = module.index("    group\n")
        end = module.index("\n}", start)
        (base / "root_dispatch.rs").write_text(module[:start] + """
    for input in group {
        input.visit(slot.get_or_insert_with(|| input.create()))?;
    }
    Ok(())""" + module[end:], encoding="utf-8")
        _, _, control = compile_worker(base, "loop-control")
        print("plain loop control", len(control), "bytes")
        m.check(len(control) == 378, "loop control")


def build():
    symbol, addr, body = compile_worker(m.HERE, "snapshot-dispatch")
    size = len(body)
    loop_control()
    read, frames, slots = m.read_image()
    report = m.collect(read, frames, slots)
    native = read(".text", START, frames[START] - START)
    verify_body(body, native)
    report["worker"] = dict(start=START, end=frames[START], source_symbol=symbol,
                            source_va=addr, target_body_sha256=m.sha(native),
                            source_body_sha256=m.sha(body), relocations=[], raw_equal_bytes=size)
    return report, body


def shard(worker):
    path = str(m.HERE.relative_to(m.ROOT))
    return dict(schema_version=1, windows=[dict(
        id="node115-storage-a-root-dispatch-26e1660", component="storage",
        dependency="vendored-crates", target="node115", start=START, end=worker["end"],
        label="Rayon 1.10.0 storage root Folder::consume_iter (0x26e1660)",
        source_kind="Rayon 1.10.0 on reconstructed storage slot visits with rustc 1.95.0",
        boundary_basis="Complete #115 FDE and Rust STT_FUNC/FDE, raw equal, zero relocation fields. Both indirect method slots mapped for all 59 inputs.",
        evidence=path + "/records.json", target_body_sha256=worker["target_body_sha256"],
        source=dict(path=path + "/rebuilt.hex", encoding="hex", offset=0,
                    length=worker["end"] - START, body_sha256=worker["source_body_sha256"]))])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, body = build()
    files = {m.HERE / "records.json": json.dumps(report, indent=2) + "\n",
             m.HERE / "rebuilt.hex": body.hex() + "\n",
             SHARD: json.dumps(shard(report["worker"]), indent=2) + "\n"}
    if args.write:
        m.check(not SHARD.exists(), "shard exists")
    for path, data in files.items():
        if args.write:
            path.write_text(data, encoding="utf-8")
        else:
            m.check(path.read_text(encoding="utf-8") == data, str(path))
    print(m.HERE.name, m.SHA)
    print(report["worker"])
    print("59 descriptors at", len({r["table"] for r in report["rows"]}), "addresses")


if __name__ == "__main__":
    main()
