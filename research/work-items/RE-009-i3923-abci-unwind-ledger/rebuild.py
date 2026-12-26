"""Rebuild selected entries absent from the shared unwind results. Compile only."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile

from ledger import HERE, ITEMS, require, uc

PACKETS = {
    0x548CE30: "RE-009-i3910-storage-dec25-state-setup",
    0x41F9720: "RE-009-i3923-abci-dec25-weighted-median",
    0x54CAE80: "RE-009-i3923-abci-dec24-vote-step",
    0x54CA6B0: "RE-009-i3923-abci-dec25-vote-step-recording",
    0x50EE500: "RE-009-i3923-abci-dec25-vote-collector",
}


def build(va, folder, out):
    spec = importlib.util.spec_from_file_location("probe", folder / "verify.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    if va == 0x548CE30:
        probe.build(out, probe.UNITS[0])
    elif va == 0x50EE500:
        part, = [m for m in probe.PARTS if m.START == va]
        part.build(out)
    elif va == 0x54CA6B0:
        probe.step.build(out)
    else:
        probe.build(out)


def recover(va, target):
    folder = ITEMS / PACKETS[va]
    records = json.loads((folder / "records.json").read_bytes())["records"]
    row, = [r for r in records if r["start"] == va]
    size = target.fdes[va]["end"] - va
    expected = target.body(va, size)
    matches = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        build(va, folder, out)
        for path in sorted(out.rglob("*.rcgu.o")):
            data = path.read_bytes()
            if not data.startswith(b"\x7fELF"):
                continue
            obj = uc.Object(data)
            for _, section, offset, length in obj.functions():
                if length != size:
                    continue
                body, fields = obj.body(section, offset, size)
                if hashlib.sha256(body).hexdigest() != row["source_body_sha256"]:
                    continue
                require(uc.same_code(body, fields, expected) and obj.relaxed(section, offset, body, expected),
                        "function does not match outside relocations")
                frame = obj.frame(section, offset)
                matches.append(dict(start=va, end=va + size, packet=folder.name,
                                    source_body_sha256=row["source_body_sha256"],
                                    target_body_sha256=hashlib.sha256(expected).hexdigest(),
                                    compiled={k: frame[k] for k in ("start", *uc.FIELDS)}))
    require(len(matches) == 1, f"{va:#x}: {len(matches)} matching functions")
    return matches[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for va in sorted(PACKETS):
        record = recover(va, target)
        records.append(record)
        print(hex(va), uc.cause(record["compiled"], target.frame(va)), flush=True)
    doc = dict(target_sha256=uc.SHA256, records=records)
    data = json.dumps(doc, default=bytes.hex, indent=2) + "\n"
    if args.write:
        (HERE / "frames.json").write_text(data)
    else:
        require(data == (HERE / "frames.json").read_text(), "frame replay")
