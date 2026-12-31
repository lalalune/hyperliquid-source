"""Register the merged .rodata string and constant fragments that zstd-sys code in node #115 references directly.

Usage: python3 verify.py CACHE [--write]   rebuild the zstd-sys objects (RE-002-node115-zstd-source-link recipe) and check or write
       python3 verify.py                   check the committed pool.bin and records.json against #115 and the registry only
"""
import argparse
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("RE-002-node115-zstd-source-link")
sys.path.insert(0, str(PRIOR))
import rebuild as z  # noqa: E402
from rebuild import require, digest  # noqa: E402

SHARD = ROOT / "research/data-windows/dep-native-libraries-zstd-merged-pools.json"
SELF = "research/data-windows/dep-native-libraries-zstd-merged-pools.json"
REL = lambda p: p.relative_to(ROOT).as_posix()


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def node_rodata():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == z.TARGET, "target digest")
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    ro = ELFFile(BytesIO(raw)).get_section_by_name(".rodata")
    return ro.data(), ro["sh_addr"]


def registered():
    out = []
    files = ["research/data-windows.json"] + sorted(REL(p) for p in (ROOT / "research/data-windows").glob("*.json"))
    for f in files:
        if f == SELF:
            continue
        for w in json.loads((ROOT / f).read_text()).get("data_windows", []):
            out.append((w["address"], w["address"] + w["size"], w["id"]))
    return out


def fragments(objects):
    """Every PC32 field of every placed zstd text section into a SHF_MERGE section (strings or constants, by .LC label or section symbol)."""
    import struct
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    prior = json.loads((PRIOR / "linked-comparison.json").read_bytes())
    raw_node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    text = ELFFile(BytesIO(raw_node)).get_section_by_name(".text")
    tdata, tbase = text.data(), text["sh_addr"]
    data, base = node_rodata()
    found = dict()
    refs = 0
    for t in prior["text_placements"]:
        obj = objects[t["unit"]]
        va = t["va"]
        for off, kind, name, owner, value, addend in z.relocations(obj, t["section"]):
            if owner is None:
                continue
            sec = obj.get_section_by_name(owner)
            if not sec["sh_flags"] & 0x10:
                continue
            require(kind == 2, "PC32 field")
            disp, = struct.unpack_from("<i", tdata, va + off - tbase)
            dest = va + off + 4 + disp
            raw = sec.data()
            v = value + addend + 4
            if sec["sh_flags"] & 0x20:
                piece = raw[v:raw.index(0, v) + 1]
            else:
                piece = raw[v:v + sec["sh_entsize"]]
            require(data[dest - base:dest - base + len(piece)] == piece, "node bytes at %#x" % dest)
            refs = refs + 1
            key = (dest, len(piece))
            found.setdefault(key, dict(va=dest, size=len(piece), hex=piece.hex(), section=owner, strings=bool(sec["sh_flags"] & 0x20), users=[]))
            found[key]["users"].append([va, va + off, t["unit"], name])
    return sorted(found.values(), key=lambda f: (f["va"], -f["size"])), refs


def choose(frags):
    taken = registered()
    keep, already, nested = [], [], []
    for f in frags:
        a, e = f["va"], f["va"] + f["size"]
        hit = [t for t in taken if t[0] < e and a < t[1]]
        if hit:
            already.append(dict(va=hex(a), size=f["size"], windows=[t[2] for t in hit]))
            continue
        if keep and a < keep[-1]["va"] + keep[-1]["size"]:
            last = keep[-1]
            require(e <= last["va"] + last["size"], "partial overlap %#x" % a)
            nested.append(dict(va=hex(a), size=f["size"], inside=hex(last["va"])))
            continue
        keep.append(f)
    return keep, already, nested


def outputs(keep, already, nested, refs):
    blob, rows = bytearray(), []
    for f in keep:
        f["offset"] = len(blob)
        blob.extend(bytes.fromhex(f["hex"]))
    report = dict(target_sha256=z.TARGET, crate_sha256=z.CRATE, lock_sha256=z.LOCK, pool_bin_sha256=digest(bytes(blob)),
                  references=refs, registered=keep, already_registered=already, nested=nested)
    for f in keep:
        body = bytes.fromhex(f["hex"])
        kind = "string" if f["strings"] else "constant"
        rows.append(dict(id="node115-zstd-merged-%x" % f["va"], target="node115", component="foundation", dependency="native-libraries",
                         label="zstd-sys 2.0.13 merged %s %#x (%d B, %d references)" % (kind, f["va"], f["size"], len(f["users"])),
                         section=".rodata", address=f["va"], size=f["size"], target_body_sha256=digest(body),
                         source=dict(path=REL(HERE / "pool.bin"), encoding="binary", offset=f["offset"], length=f["size"], body_sha256=digest(body)),
                         source_kind="GCC 13.3 zstd-sys 2.0.13+zstd.1.5.6 %s piece (%s) named by a PC32 field of a placed zstd function (destination = field address + 4 + displacement read from #115)" % (kind, f["section"]),
                         boundary_basis="One merged-section unit: a NUL-terminated string or one sh_entsize constant, at the destination of a PC32 field (P + 4 + displacement from #115); piece offset = symbol value + addend + 4; bytes compared",
                         evidence=REL(HERE / "records.json")))
    return dict([(HERE / "pool.bin", bytes(blob)), (HERE / "records.json", (json.dumps(report, indent=1) + "\n").encode()),
                 (SHARD, (json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=1) + "\n").encode())])


def offline_check():
    data, base = node_rodata()
    rep = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
    blob = (HERE / "pool.bin").read_bytes()
    require(digest(blob) == rep["pool_bin_sha256"], "pool.bin")
    taken = registered()
    for f in rep["registered"]:
        body = blob[f["offset"]:f["offset"] + f["size"]]
        require(body.hex() == f["hex"] and data[f["va"] - base:f["va"] - base + f["size"]] == body, "bytes %#x" % f["va"])
        require(data[f["va"] - base + 1:f["va"] - base + 1 + f["size"]] != body and data[f["va"] - base - 1:f["va"] - base - 1 + f["size"]] != body, "shift %#x" % f["va"])
        require(not any(t[0] < f["va"] + f["size"] and f["va"] < t[1] for t in taken), "registered elsewhere %#x" % f["va"])
    return dict(references=rep["references"], windows=len(rep["registered"]), bytes=len(blob),
                already_registered=len(rep["already_registered"]), nested=len(rep["nested"]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cache", type=Path, nargs="?")
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    if a.cache is None:
        print("offline", offline_check())
        return
    with tempfile.TemporaryDirectory() as out:
        objects = z.build(Path("/usr/bin"), Path(out), a.cache.resolve())
        frags, refs = fragments(objects)
    keep, already, nested = choose(frags)
    print("fields to merged pieces %d, distinct pieces %d, already registered %d, nested %d, new %d (%d B)" % (
        refs, len(frags), len(already), len(nested), len(keep), sum(f["size"] for f in keep)))
    for path, raw in outputs(keep, already, nested, refs).items():
        if a.write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    print("offline", offline_check())
    print("OK")


if __name__ == "__main__":
    main()
