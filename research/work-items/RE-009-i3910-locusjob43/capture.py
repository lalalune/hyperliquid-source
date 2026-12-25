"""Read Rust STT_FUNC, RELA, CFI, LSDA and constant data. No node input."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u


def need(ok, note):
    if not ok:
        raise ValueError(note)


def take(group, name, n):
    if group in ("shim", "direct"):
        return ("BufWriter" in name and "4Sink" in name and "4drop" in name) or (
            "drop_in_place" in name and "5error5Error" in name)
    if ("CallbackB" in name or name in ("visit_locus", "slots_59") or
            "producer_consumer6helper" in name or "6Folder12consume_iter" in name):
        return True
    if group in ("fields", "a", "b13", "b14", "obj13"):
        return False
    if group == "linked":
        return (n == 366 and "SnapshotRoot" in name) or (n == 174 and "in_worker17" in name)
    if "SnapshotRoot" in name:
        return n in (160, 316)
    if "BufWriter" in name:
        return n == 568
    return n in (160, 164, 983, 964, 393, 427, 479, 611, 549, 302)


def get(obj, sec, names, n):
    body = obj.section(sec)
    need(n == len(body), "STT_FUNC section")
    fields = []
    for k, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        need(body[k:k+4] == bytes(4), "unplaced RELA")
        f = dict(offset=k, kind=kind, addend=add, symbol=obj.symbol(sym))
        fields.append(f)
    frame = obj.frame(sec, 0)
    need(frame and frame["range"] == n, (names, "frame"))
    encoded = {k:frame[k].hex() if type(frame[k]) == bytes else frame[k] for k in u.FIELDS}
    return dict(symbols=names, section=sec, body=body.hex(), fields=fields, frame=encoded)


def main(root, dst):
    rows, objects = {}, []
    for group in ("fields", "a", "linked", "b13", "b14", "obj13", "obj14", "shim", "direct"):
        folder = root/("a" if group == "fields" else group)
        pattern = "parallel.o" if group == "fields" else (
            "parallel.parallel.*.rcgu.o" if group in ("a", "linked") else
            "leaf.leaf.*.rcgu.o" if group in ("shim","direct") else "probe.probe.*.rcgu.o")
        found = []
        for path in sorted(folder.glob(pattern)):
            data = path.read_bytes()
            need(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH",data,16) == (1,62), "ET_REL")
            obj = u.Object(data)
            for names, sec, off, n in obj.functions():
                if any(take(group, name, n) for name in names):
                    need(off == 0, "whole section")
                    found.append(dict(object=path.name, **get(obj, sec, names, n)))
            objects.append([group, path.name, sha256(data).hexdigest()])
        need(found, group)
        rows[group] = found
        print(group, len(found), [len(r["body"])//2 for r in found])
    raw = (json.dumps(dict(profiles=rows, objects=objects), sort_keys=True, indent=2)+"\n").encode()
    dst.write_bytes(raw)
    print(sha256(raw).hexdigest(),len(raw))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))

