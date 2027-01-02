"""Redacted Cargo and ELF layout witnesses, one release/recon per argument. MIT."""
import hashlib
import json
import re
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile


def sha(b):
    return hashlib.sha256(b).hexdigest()


def record(exe):
    fp, = sorted(exe.parent.glob(".fingerprint/*/bin-recon.json"))
    meta = json.loads(fp.read_text())
    cargo = {k: meta[k] for k in ("rustc", "target", "profile", "path", "rustflags", "config")}
    cargo["deps"] = {name: n for _, name, _, n in meta["deps"]}
    with exe.open("rb") as stream:
        elf = ELFFile(stream)
        sections = {}
        for name in [".rodata", ".gcc_except_table", ".eh_frame", ".text", ".data.rel.ro"]:
            s = elf.get_section_by_name(name)
            sections[name] = [hex(s["sh_addr"]), hex(s["sh_size"]), sha(s.data())]
        comment = elf.get_section_by_name(".comment").data().decode().strip("\0").split("\0")
        data = elf.get_section_by_name(".rodata").data()
        paths = re.findall(rb"(/[a-zA-Z0-9_/-]+/project)(/src/[^\x00\s]+?\.rs)", data)
        roots = {p for p, _ in paths}
        root, = roots
        files = sorted(s for _, s in paths)
    return dict(elf=sha(exe.read_bytes()), cargo=cargo, comment=comment, sections=sections,
                prefix=[len(root), sha(root)], count=len(files), suffixes=sha(b"\0".join(files)))


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(json.dumps(record(Path(arg)), indent=2, sort_keys=True))
