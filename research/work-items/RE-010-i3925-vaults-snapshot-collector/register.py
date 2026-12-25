"""Register just the deposit collector as shared alloc code after both replays."""
import json
from pathlib import Path
import subprocess
import sys

from measure import VEC, digest, require
from vaults_registry_i3925 import load, upsert_windows

HERE = Path(__file__).resolve().parent


def main(first, second):
    raw = subprocess.check_output([sys.executable, "-B", HERE/"measure.py", first, second])
    require(raw == (HERE/"records.json").read_bytes(), "comparison drift")
    row = json.loads(raw)["snapshot"]
    source = bytes.fromhex(row["probe_bytes"])
    text = (HERE/"probe.hex").read_bytes()
    require(text == (source.hex()+"\n").encode(), "excerpt drift")
    paths = HERE.relative_to(Path.cwd())
    doc, body = str(paths/"records.json"), str(paths/"probe.hex")
    end = row["node"]["end"]
    window = dict(
        id="node115-i3925-follower-vector-3dda220", component="vaults",
        dependency="rust-alloc", target="node115", start=VEC, end=end,
        label="Follower iterator to amount Vec (0x3dda220)",
        evidence=doc, target_body_sha256=digest(bytes.fromhex(row["node_bytes"])),
        source_kind="rustc 1.95.0 ThinLTO, independent first-row allocation and Vec::extend",
        source=dict(path=body, encoding="hex", offset=0, length=len(source),
                    body_sha256=digest(source)),
        boundary_basis="Complete ELF FDE and LSDA, 0x3bcc480 direct call and linked gather symbol",
        relocations=dict(path=doc, pointer=["snapshot", "fields"]))
    hits = [w for w in load()["windows"] if w["id"] == window["id"] or
            (w["target"] == "node115" and w["start"] < end and VEC < w["end"])]
    require(not hits or hits == [window], "conflicting collector")
    if not hits:
        upsert_windows([window], shard="research/byte-windows/dep-rust-alloc-02.json",
                       evidence={doc: digest(raw), body: digest(text)})


if __name__ == "__main__":
    main(*sys.argv[1:])
