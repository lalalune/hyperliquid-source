"""Inspect complete post-ThinLTO inputs and one Cargo PIE per compilation."""
import json
from pathlib import Path
import sys

from check import ARCHIVE, PAIR, HERE, CASES, TARGET, base, refs, scan, require, sha, verify, unwind, remark


def object_record(folder, row):
    """Check every ET_REL relocation and the object's FDE. Include the literal symbol and addend."""
    expected = [(f["offset"], f["kind"], f["delta"]-4) for f in row["fields"]]
    found = []
    for path in sorted(folder.glob("*.o")):
        blob = path.read_bytes()
        obj = refs.uc.Object(blob)
        for names, section, pos, n in obj.functions():
            if n != row["bytes"] or row["symbol"] not in map(refs.plain, names):
                continue
            code, masks = obj.body(section, pos, n)
            if sha(code) != row["sha256"]:
                continue
            require(sorted(masks) == [(off, 4) for off, _, _ in expected], "object masks")
            rels = []
            for site, (kind, idx, add) in sorted(obj.relocations(section).items()):
                if not pos <= site < pos+n:
                    continue
                label, _, sec, _, _ = obj.syms[idx]
                rels.append([site-pos, kind, add, obj.text(label) if label else obj.section_name(sec)])
            require([tuple(r[:3]) for r in rels] == expected, "object offsets, kinds or addends")
            found.append(dict(member=path.name, sha256=sha(blob), names=names, section=obj.section_name(section),
                              relas=rels, frame=unwind(obj.frame(section, pos)), bytes=code.hex()))
    result, = found
    return result


def linked(folder, elf, row, t):
    start = elf.caller(row)
    raw = object_record(folder, row)
    code = elf.read(start, row["bytes"])
    offsets = [f["offset"] for f in row["fields"]]
    require(scan.mask(code, offsets).hex() == raw["bytes"], "link changed non-field bytes")
    details = []
    for f in row["fields"]:
        rel = scan.linked_field(elf, start, f, t)
        c = f["compiled"]
        if "function" in c:
            dest = int(rel["to"], 16)
            helper = elf.read(dest, c["size"])
            rel["linked_sha256"] = sha(helper)
            rel["masked_sha256"] = sha(scan.mask(helper, c["fields"]))
            require(rel["masked_sha256"] == c["sha256"], "helper hash")
        details.append(dict(offset=f["offset"], **rel))
    return dict(start=hex(start), frame=base.frame(elf, start), object=raw["bytes"],
                et_rel=raw, unwind=unwind(elf.elf.frame(start)), code=code.hex(),
                image_sha256=sha(elf.elf.data), fields=details)


def extract(folder, name, t, library):
    fixed = name in ("251", "lean")
    elf = base.Link(folder/"probe")
    rows = refs.windows(folder, t, [ARCHIVE, PAIR] if fixed else [ARCHIVE], library)
    root, = [r for r in rows if r["symbol"] == "_ZN21node115_archive_block6reader11BlockReader4scan"]
    selection = [root]
    if fixed:
        edge, = [f for f in root["fields"] if f["offset"] == 0x4f9]
        child, = [r for r in rows if int(r["start"], 16) == PAIR and r["symbol"] == edge["compiled"]["function"]]
        selection.append(child)
    for r in selection:
        del r["body"]  # The classifier's observed-displacement overlay is never used here.
        r["harness"] = HERE.name+"/"+name
        verify.check(t, r)
    links = [linked(folder, elf, r, t) for r in selection]
    print(name, links[0]["image_sha256"], verify.summary(selection[:1]))
    return dict(rows=scan.portable(selection), links=links, members=len(list(folder.glob("*.o"))))


def main():
    work = Path(sys.argv[1])
    dest = work/"evidence"
    dest.mkdir()
    t = refs.Target()
    require(sha(t.elf.data) == TARGET, "node identity")
    library = refs.placer.library()
    packages = {name: extract(work/name, name, t, library) for name in CASES}
    for name, data in [("records", packages["251"]["rows"][:1]), ("links", packages)]:
        (dest/(name+".json")).write_text(json.dumps(data, separators=(",", ":"))+"\n", encoding="utf-8")
    for name in ("250", "251"):
        output = []
        for line in (work/name/"build.log").read_text(encoding="utf-8").splitlines():
            if remark(line) is not None:
                output.append(line)
        (dest/("inline-"+name+".log")).write_text("\n".join(output)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
