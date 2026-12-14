"""Rebuild full Rust symbol bodies for the restore and raw-hash call boundaries."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from verify import HERE, ROOT, Target, compare, require, sha
from elf_index import sections

# The restored() candidate built by the target's compiler has a different
# extent. Keep it next to the older compiler's candidate without double counting.
PROBES = [
    ("restore", "1.94.1", "node115_abci_restore_probe", "restored", [0x564a680]),
    ("restore", "1.95.0", "node115_abci_restore_probe", "restored", [0x564a680]),
    ("bridge", "1.95.0", "root_probe", "root_bridge", [0x2bb37c0, 0x548d8c0, 0x548dad0]),
]


def extract(directory, crate, method):
    """Bind the complete local STT_FUNC to its own ET_REL section and RELA entries."""
    matches = []
    for path in sorted(directory.glob(f"{crate}-*.{crate}.*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        require(struct.unpack_from("<HH", data, 16) == (1, 62), path.name)
        secs = sections(data)
        headers = struct.unpack_from("<Q", data, 40)[0]
        stride = struct.unpack_from("<H", data, 58)[0]

        def contents(index):
            sec = secs[index]
            return data[sec["offset"]:sec["offset"] + sec["size"]]

        def links(index):
            return struct.unpack_from("<II", data, headers + index * stride + 40)

        for tab, sec in enumerate(secs):
            if sec["type"] != 2:
                continue
            names = contents(links(tab)[0])
            token = f"{len(crate)}{crate}{len(method)}{method}17h"
            for name, info, _, idx, start, length in struct.iter_unpack("<IBBHQQ", contents(tab)):
                if info & 15 != 2 or not idx:
                    continue
                symbol = names[name:names.index(0, name)].decode()
                if token not in symbol:
                    continue
                body = contents(idx)
                require(secs[idx]["name"] == ".text." + symbol and
                        start == 0 and length == len(body), symbol)
                relocs = []
                for ri, rs in enumerate(secs):
                    if rs["type"] != 4 or links(ri) != (tab, idx):
                        continue
                    for offset, r_info, addend in struct.iter_unpack("<QQq", contents(ri)):
                        kind = r_info & 0xffffffff
                        require(kind in (2, 4, 9) and offset + 4 <= length, hex(offset))
                        relocs.append(dict(offset=offset, kind=kind, width=4, addend=addend))
                matches.append((body, relocs))
    result, = matches
    return result


def compile_probe(out, project, version):
    cmd = ["cargo", "+" + version, "build", "--offline", "--locked", "--release",
           "--manifest-path", str((HERE / project / "Cargo.toml").relative_to(ROOT)),
           "--target-dir", str(out)]
    print("RUSTFLAGS='-C save-temps'", *cmd, flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True, env={**os.environ, "CARGO_BUILD_JOBS": "3",
                                                  "RUSTFLAGS": "-C save-temps"})


def compare_probes(workspace, write):
    target = Target()
    bodies = bytearray()
    records = []
    for project, version, crate, method, starts in PROBES:
        out = workspace / f"{project}-{version}"
        compile_probe(out, project, version)
        source, relocations = extract(out / "release/deps", crate, method)
        offset = len(bodies)
        bodies.extend(source)
        for start in starts:
            native = target.body(start)
            result = compare(source, native, relocations) if len(source) == len(native) else None
            if project == "restore" and version == "1.94.1":
                require(result and result["relocation_qualified"] and not result["raw_equal"],
                        "restore probe mismatch")
            else:
                require(result is None, "review changed extent")
            # On an extent mismatch these are source-side RELA records only.
            # No relocation mask or aligned metrics are assigned to that candidate.
            row = dict(start=start, end=start+len(native), target_body_sha256=sha(native),
                       compiler=version, probe=project, function=f"{crate}::{method}",
                       source_offset=offset, source_length=len(source),
                       source_body_sha256=sha(source), comparison=result)
            row["relocations" if result else "source_relocations"] = relocations
            records.append(row)
            print(hex(start), version, len(source), "vs", len(native),
                  result if result else "extent mismatch")
    report = dict(target_sha256=sha(target.data), records=records)
    for path, data in [(HERE / "bodies.bin", bodies),
                       (HERE / "compiled.json", (json.dumps(report, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
        print(path.name, sha(data))


if __name__ == "__main__":
    base = ROOT / "work/abci-identity"
    base.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=base) as directory:
        compare_probes(Path(directory), sys.argv[1:] == ["--write"])
