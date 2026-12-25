"""Read one Rust PIE and its actual linker inputs at a time."""
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

P = Path("research/work-items/RE-009-i3910-scan-pair")
sys.path.insert(0, str(P))
import capture
import check as reader

BODY = 0x26ac2d0
sha, require = reader.sha, reader.require


def inputs(folder):
    members, code = set(), {}
    for line in (folder/"link.map").read_text().splitlines():
        if not (m := re.search(r"\s(/\S+\.rcgu\.o):\(", line)):
            continue
        obj = Path(m[1])
        members.add(obj)
        if ":(.text." in line:
            addr, _, length, *_ = line.split()
            code[(int(addr, 16), int(length, 16))] = obj
    require(members, "no Rust objects")
    return sorted(members), code


def linked(folder, elf, where, row, target, members, code):
    """Resolve duplicate glues by the actual calls and the LLD map."""
    member = code[(where, row["bytes"])]
    path = folder/f"group.{members.index(member):04d}.o"
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        shutil.copyfile(path, Path(tmp)/path.name)
        obj = capture.object_record(Path(tmp), row)
    raw = elf.read(where, row["bytes"])
    require(reader.scan.mask(raw, [f["offset"] for f in row["fields"]]).hex() == obj["bytes"],
            "ELF changed the compiler body")
    details = []
    for f in row["fields"]:
        detail = reader.scan.linked_field(elf, where, f, target)
        ref = f["compiled"]
        if "function" in ref:
            helper = elf.read(int(detail["to"], 16), ref["size"])
            detail["linked_sha256"] = sha(helper)
            detail["masked_sha256"] = sha(reader.scan.mask(helper, ref["fields"]))
            require(detail["masked_sha256"] == ref["sha256"], "helper identity")
        details.append(dict(offset=f["offset"], **detail))
    return dict(start=hex(where), object=obj["bytes"], et_rel=obj, code=raw.hex(), map_member=member.name,
                fields=details, frame=reader.base.frame(elf, where), unwind=reader.unwind(elf.elf.frame(where)),
                image_sha256=sha(elf.elf.data))


def gather(directory, name, target, library):
    folder = directory/name
    elf = reader.base.Link(folder/"probe")
    members, code = inputs(folder)
    starts = [reader.ARCHIVE, reader.PAIR] + ([BODY] if name == "key3" else [])
    records = reader.refs.windows(folder, target, starts, library)
    rows, links = [], []
    for i, addr in enumerate(starts):
        choices = [r for r in records if int(r["start"], 16) == addr]
        if i == 0:
            row, = [r for r in choices if r["symbol"] == "_ZN21node115_archive_block6reader11BlockReader4scan"]
            where = elf.caller(row)
        else:
            fields = [f for f in rows[-1]["fields"] if f["to"] == hex(addr)]
            require(len(fields) == i, "direct edges")
            destinations = [elf.destination(where, f["offset"], f["kind"], f["delta"]) for f in fields]
            require(len(set(destinations)) == 1 and destinations[0][1] is None, "ambiguous destination")
            where = destinations[0][0]
            choices = [r for r in choices if r["symbol"] == fields[0]["compiled"]["function"]]
            require(choices and all(r == choices[0] for r in choices), "differing masked definitions")
            row = choices[0]
        del row["body"]  # Discard the classifier's overlay with observed displacements.
        row["harness"] = "RE-009-i3910-pair-cleanup/"+name
        reader.verify.check(target, row)
        image = linked(folder, elf, where, row, target, members, code)
        reader.object_fields(target, row, image)
        rows.append(row)
        links.append(image)
        print(name, row["start"], image["start"], image["et_rel"]["member"], reader.verify.summary([row]))
    return dict(rows=reader.scan.portable(rows), links=links, objects=len(members),
                source=(folder/"source.sha256").read_text().split()[0])


if __name__ == "__main__":
    if sys.argv[1] == "--copy":
        folder = Path(sys.argv[2])
        members, _ = inputs(folder)
        for i, obj in enumerate(members):
            shutil.copyfile(obj, folder/f"group.{i:04d}.o")
        print("retained", len(members), "Rust objects")
    else:
        work = Path(sys.argv[1])
        t = reader.refs.Target()
        require(sha(t.elf.data) == reader.TARGET, "wrong node")
        print("#115", reader.TARGET)
        library = reader.refs.placer.library()
        packets = {name: gather(work, name, t, library) for name in ("cold46", "key3")}
        out = work/"evidence"
        out.mkdir()
        (out/"links.json").write_text(json.dumps(packets, separators=(",", ":"))+"\n")
