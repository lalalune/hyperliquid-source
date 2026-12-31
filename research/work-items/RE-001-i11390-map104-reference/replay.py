"""Build the 104-byte row reference formatter and test its six bindings offline."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, "tools")
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require, same_code

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
MODEL = ITEMS / "RE-001-i11390-p03-l1map-debug-map-rows"
NEIGHBOUR = ITEMS / "RE-012-i3927-node-runtime-dec24-wave7/records.json"
VA = 0x4D9A780
ENTRIES = 0x50ED260
SIBLING = 0x4D9A8D0
PANIC = 0x1680E80
KINDS = {23: 2, 246: 4, 280: 2, 303: 2, 310: 2, 321: 9}
SIZE = 325


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    # The only change to the existing MIT 104-byte probe is the reference.
    directory = MODEL / "harness-b/src"
    old = (directory / "main.rs").read_bytes()
    require(old.count(b"<L1Map<") == 1, "probe entry")
    new = old.replace(b"<L1Map<", b"<&L1Map<")
    module = (directory / "l1_map.rs").read_bytes()
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "high.rs").write_bytes(new)
        (out / "l1_map.rs").write_bytes(module)
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
                        "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                        "-Ccodegen-units=4", "-Clto=thin", "-Csave-temps", "-Clinker=/usr/bin/true",
                        "high.rs"], cwd=out, check=True)
        objects = [Object(p.read_bytes()) for pat in ("high.high.*.o", "high.core-*.o")
                   for p in sorted(out.glob(pat))]
    obj, symbol, section, off, n = next(
        (obj, name, sec, start, size)
        for obj in objects for names, sec, start, size in obj.functions()
        for name in names if "3fmtRINt" in name and "5L1Map" in name and "5Debug3fmt" in name)
    require(n == SIZE and off == 0, "reference formatter")
    code, fields = obj.body(section, off, n)
    require(fields == tuple((k, 4) for k in KINDS), "field set")
    record = {"module": sha(module), "original": sha(old), "probe": sha(new),
              "symbol": symbol, "code": code.hex(), "bindings": {}}
    frame = obj.frame(section, off)
    require(frame["range"] == SIZE and frame["lsda"] is None and frame["personality"] is None, "frame")
    record.update(cie=frame["cie"].hex(), cfa=frame["cfa"].hex())

    for pos, (kind, idx, addend) in sorted(obj.relocations(section).items()):
        require(kind == KINDS[pos] and addend == -4, "kind or addend")
        name = obj.symbol(idx)
        found = [(o, sh, val, count)
                 for o in objects for i, (_, _, sh, val, count) in enumerate(o.syms)
                 if sh and count and o.symbol(i) == name]
        (owner, sh, val, count), = found
        raw = owner.section(sh)[val:val + count]
        detail = dict(symbol=name, kind=kind, addend=addend, length=count, sha256=sha(raw))
        if kind == 2:
            detail["data"] = raw.hex()
            if pos == 310:
                rel, = owner.relocations(sh).items()
                at, (r, ix, add) = rel
                require(at == val and r == 1 and add == 0, "absolute path pointer")
                _, _, k, a, size = owner.syms[ix]
                detail["path"] = owner.section(k)[a:a+size].hex()
        else:
            helper, reloc = owner.body(sh, val, count)
            require(helper == raw, "raw helper")
            detail["helper"] = helper.hex()
            detail["fields"] = [list(x) for x in reloc]
        record["bindings"][str(pos)] = detail
    return record


def data_at(image, section, addr, size):
    s = image.secs[section]
    delta = addr - s["address"]
    require(0 <= delta <= s["size"] - size, "data bounds")
    offset = s["offset"] + delta
    return image.data[offset:offset+size]


def predict(image, record):
    # Resolve the five common operands from the neighbouring 24-byte formatter.
    # The sixth binds the previously compared 104-byte entries specialization.
    require(image.fdes[SIBLING]["end"] == SIBLING + 328, "sibling extent")
    other = json.loads(NEIGHBOUR.read_bytes())["records"][1]
    right = image.body(SIBLING, 328)
    require(sha(right) == other["target_body_sha256"], "sibling identity")
    sites = {site["offset"]: int(site["destination"], 16) for site in other["sites"]}
    result = {}
    require(set(record["bindings"]) == set(map(str, KINDS)), "bindings")
    for pos, kind in KINDS.items():
        item = record["bindings"][str(pos)]
        require(item["kind"] == kind and item["addend"] == -4, "RELA")
        if pos == 246:
            dest = ENTRIES
            require("8DebugMap7entries" in item["symbol"], "entries symbol")
            archived = (MODEL / "bodies.bin").read_bytes()[474:948]
            require(len(archived) == 474 and archived == bytes.fromhex(item["helper"]), "entries identity")
        else:
            field = pos if pos == 23 else pos + 3
            dest = SIBLING + field + 4 + struct.unpack_from("<i", right, field)[0]
            if kind == 9:
                require(item["symbol"].endswith("9panicking9panic_fmt"), "panic symbol")
                require(sites[field] == PANIC and image.slots.get(dest) == hex(PANIC), "panic slot")
            else:
                require(dest == sites[field], "sibling data")
        if kind == 2:
            src = bytes.fromhex(item["data"])
            area = ".data.rel.ro" if pos == 310 else ".rodata"
            require(src == data_at(image, area, dest, len(src)), "constant")
            if pos == 310:
                path = bytes.fromhex(item["path"])
                require(struct.unpack("<QQII", src) == (0, 80, 1201, 13), "location")
                require(len(path) == 81 and path.endswith(b"/core/src/fmt/builders.rs\0"), "path")
                pointer = int(image.slots[dest], 16)
                require(data_at(image, ".rodata", pointer, len(path)) == path, "path bytes")
        else:
            src = bytes.fromhex(item["helper"])
            va = PANIC if kind == 9 else ENTRIES
            require(image.fdes[va]["end"] == va + len(src), "helper extent")
            require(same_code(src, item["fields"], image.body(va, len(src))), "helper body")
        require(item["length"] == len(src) and sha(src) == item["sha256"], "definition")
        result[pos] = dest
    return result


def place(code, addresses):
    require(set(addresses) == set(KINDS) and len(code) == SIZE, "placement extent")
    out = bytearray(code)
    for pos, dest in addresses.items():
        require(code[pos:pos + 4] == bytes(4), "relocation input")
        struct.pack_into("<i", out, pos, dest - (VA + pos + 4))
    return bytes(out)


def verify(image, record):
    raw = bytes.fromhex(record["code"])
    addresses = predict(image, record)
    full = place(raw, addresses)
    require(image.fdes[VA]["end"] == VA + SIZE, "target extent")
    frame = image.frame(VA)
    require(frame["range"] == SIZE and frame["lsda"] is None and frame["personality"] is None, "unwind")
    for k in ("cie", "cfa"):
        require(frame[k] == bytes.fromhex(record[k]), k)
    target = image.body(VA, SIZE)
    require(compare(full, target, [])["raw_equal"], "placed comparison")
    unplaced = compare(raw, target, [dict(offset=p, kind=k, addend=-4) for p, k in KINDS.items()])
    require(unplaced["relocation_qualified"] and unplaced["equal_non_relocation_bytes"] == 301,
            "outside relocation fields")
    lines = [f"node #115 {SHA256}", f"{VA:#x}..{VA+SIZE:#x} FDE {frame['fde']:#x}",
             f"original {sha(raw)} raw equal {sum(a == b for a, b in zip(raw, target))}/{SIZE}",
             f"placed {sha(full)} equal {SIZE}/{SIZE}", "CIE and CFA equal, no LSDA"]
    for pos, dest in addresses.items():
        bad = place(raw, {**addresses, pos: dest+1})
        require(not compare(bad, target, [])["raw_equal"], "altered address")
        lines.append(f"offset {pos} type {KINDS[pos]} addend -4 to {dest:#x} "
                     f"field {full[pos:pos+4].hex()} rejected +1")
    wrong = place(raw, {**addresses, 246: 0x50ED9E0})
    require(not compare(wrong, target, [])["raw_equal"], "neighbouring entries")
    lines.append("rejected entries for 24-byte rows at 0x50ed9e0")
    for n in range(SIZE):
        bad = bytearray(full)
        bad[n] ^= 1
        require(not compare(bad, target, [])["raw_equal"], "bit control")
    lines.append("rejected 325 one-bit mutations, including all 24 field bytes")
    return full, "\n".join(lines) + "\n"


if __name__ == "__main__":
    image = load_target()
    result = build()
    linked, log = verify(image, result)
    outputs = {"object.json": (json.dumps(result, indent=2, sort_keys=True)+"\n").encode(),
               "placed.bin": linked, "offline.log": log.encode()}
    for name, data in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
    print(log, end="", flush=True)
