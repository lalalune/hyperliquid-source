#!/usr/bin/env python3
"""Statically dump #115 Listener::bind FDE/object evidence; never execute either binary."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = next(path for path in Path(__file__).resolve().parents
            if (path / "artifacts/node/115/hl-node").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-node115-registry-keys"))
from replay import Units, image, stable  # noqa: E402

BIND = {"A": 0x2A64130, "B": 0x2B905A0}
PROBE = "8incoming8Listener4bind28"


def run(args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def main(directory, output):
    directory = Path(directory).resolve()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    im = image()
    units = Units(directory, "listen-bind")
    name, = (n for n in units.all if n.startswith("_ZN") and PROBE in n)
    function = units.func(None, (name, "", 0, 0, 0))
    obj, _, section, source = function
    deps = directory / "release/deps"
    object_path = None
    for path in sorted(deps.glob("listen_bind-*.o")):
        if name.encode() in path.read_bytes():
            from replay import Object
            candidate = Object(path)
            if any(n == name and s == section for n, s, *_ in candidate.symbols):
                object_path = path
                break
    if object_path is None:
        raise ValueError("owning object not found")
    source_asm = run(["objdump", "-drwC", "-Mintel", "--section=" + section, str(object_path)])
    (output / "source-object.asm").write_text(source_asm)
    (output / "source-object.bin").write_bytes(source)
    linked = directory / "release/listen-bind"
    nm = run(["nm", "-S", "--defined-only", str(linked)])
    row = next(line for line in nm.splitlines() if line.endswith(" " + name))
    start_s, size_s, kind, _ = row.split(None, 3)
    linked_start = int(start_s, 16)
    linked_size = int(size_s, 16)
    frames = run(["readelf", "--debug-dump=frames", str(linked)])
    fde = []
    for line in frames.splitlines():
        match = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if match and int(match.group(1), 16) == linked_start:
            fde.append(line.strip())
    if len(fde) != 1:
        raise ValueError(f"linked FDEs for {linked_start:#x}: {fde}")
    linked_asm = run([
        "objdump", "-drwC", "-Mintel",
        f"--start-address={linked_start}", f"--stop-address={linked_start + linked_size}",
        str(linked),
    ])
    (output / "source-linked.asm").write_text(linked_asm)
    native = {}
    for label, pc in BIND.items():
        start, end = im.exact_fde(pc)
        if start != pc:
            raise ValueError((label, hex(start), hex(pc)))
        body = im.read(start, end - start)
        (output / f"native-{label}.bin").write_bytes(body)
        asm = run([
            "objdump", "-d", "-Mintel", f"--start-address={start}", f"--stop-address={end}",
            str(ROOT / "artifacts/node/115/hl-node"),
        ])
        (output / f"native-{label}.asm").write_text(asm)
        native[label] = {
            "start": start,
            "end": end,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
    report = {
        "source_size": len(source),
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "symbol": stable(name),
        "mangled_symbol": name,
        "object": str(object_path),
        "section": section,
        "linked_start": linked_start,
        "linked_size": linked_size,
        "linked_fde": fde[0],
        "relocations": [
            {"offset": off, "kind": kind, "addend": addend, "symbol": stable(sym[0])}
            for off, kind, addend, sym in obj.rela(section)
        ],
        "native": native,
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
