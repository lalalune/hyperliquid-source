"""Emit unlinked candidates only after an isolated byte-progress replay."""
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from native import ARCHIVE, HERE, ROOT, archive, replay, require, sha
from byte_progress import load_coverage


def propose():
    report = replay()
    records = HERE / "records.json"
    require(archive(report) == records.read_bytes(), "record replay")
    windows = []
    files = [records]
    for i, row in enumerate(report["records"]):
        obj = ARCHIVE
        files.append(obj)
        path = str(records.relative_to(ROOT))
        windows.append(dict(
            id=row["id"], label="Action envelope payload selection and compact encoding", component="action-wire",
            target="node115", source_kind="first-party clean-room rebuild",
            start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete indexed #115 .text FDE and two identical rustc 1.95.0 "
                           "ET_REL builds. Original STT_FUNC, SHT_RELA, 92 PC32 entries, calls, CFI and LSDA checked.",
            source=dict(path=str(obj.relative_to(ROOT)), encoding="hex",
                        offset=row["source_offset"], length=row["end"]-row["start"],
                        body_sha256=row["source_body_sha256"]),
            evidence=path, relocations=dict(path=path, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=windows,
                evidence_sha256={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})


def stage():
    proposal = propose()
    meta = json.loads((ROOT/"research/byte-windows.json").read_bytes())["targets"]["node115"]
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("provenance/artifacts.json", meta["path"], *proposal["evidence_sha256"]):
            dest = root / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            try:
                os.link((ROOT/name).resolve(), dest)
            except OSError:
                shutil.copyfile(ROOT/name, dest)
        (root/"stage.json").write_bytes(archive(dict(proposal, targets={"node115": meta})))
        result = load_coverage(root, "stage.json", [dict(id="action-wire", artifact="node115")])
        totals = result["components"]["action-wire"]
        require(totals["raw_equal_windows"] == 0 and
                totals["relocation_qualified_windows"] == totals["windows"] == 1 and
                totals["bytes"] == 851 and totals["raw_equal_bytes"] == 790 and
                totals["equal_non_relocation_bytes"] == totals["non_relocation_bytes"] == 787,
                "isolated coverage")
        print("Isolated byte_progress.load_coverage", totals)
    return proposal


if __name__ == "__main__":
    (ROOT / "work/candidate-envelope.json").write_bytes(archive(stage()))
