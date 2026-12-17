"""Place the four Rust dependency functions from the held-identity comparison."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELD = HERE.with_name("RE-001-node115-held-identity")
STD = HERE.with_name("RE-002-node115-std-census")
base = runpy.run_path(str(HELD / "compare.py"))
require, sha, read = (base[n] for n in ("require", "sha", "read_va"))


def relative(data, field, next_pc):
    return next_pc + struct.unpack_from("<i", data, field)[0]


def checked_parent(work):
    """Require unchanged source, code and RELA tables even in another Cargo checkout."""
    base["run"](work)
    prior = json.loads((HELD / "comparison.json").read_bytes())
    current = json.loads((work / "comparison.json").read_bytes())
    require((work / "bodies.bin").read_bytes() == (HELD / "bodies.bin").read_bytes(), "unplaced code")
    for old, new in zip(prior["windows"], current["windows"], strict=True):
        if old["role"] in ("enabled_probe", "supplied_key_probe"):
            for row in (old, new):
                name = row["integrated_symbol"]
                require(re.fullmatch(r"_ZN12node115_base7lock_id4held(?:8contains|11contains_in)17h[0-9a-f]{16}E", name),
                        "unexpected integrated symbol")
                row["integrated_symbol"] = name[:-17]
    require(current == prior, "original report changed outside the two Cargo suffixes")


def placements(image, frames, tls, objects):
    """Derive link targets without taking a displacement from any of the four test functions."""
    sections = {s["name"]: s for s in base["sections"](image)}
    got = sections[".got"]
    data = sections[".rodata"]
    pool = image[data["offset"]:data["offset"] + data["size"]]
    links = base["relative_relocations"](image)
    got_links = {s: a for s, a in links.items() if got["address"] <= s < got["address"] + got["size"]}

    # A different caller registers this TLS object in the same group of lock operations.
    start, site = 0x156f3b0, 0x156f404
    require(frames[start] > site + 6, "registration caller")
    caller = read(image, start, site + 6 - start)
    require(bytes.fromhex("49c7c6") + struct.pack("<i", tls["tpoff"]) + bytes.fromhex("64410fb64620") in caller,
            "independent TLS state at +32")
    require(caller[-25:-10] == bytes.fromhex("64488b3c25000000004c01f7488d35") and
            caller[-6:-4] == bytes.fromhex("ff15"), "independent registration")
    destroy = relative(caller, -10, site)
    register_slot = relative(caller, -4, site + 6)
    require(frames[destroy] == destroy + 30 and links[register_slot] == 0x5ca0d20, "destructor and registrar")

    # Three independent DB root formatting operations use the one-argument template.
    sites = [0x57c44bb, 0x4e33fab, 0x5a00859]
    pieces = set()
    for loc in sites:
        lea = read(image, loc, 7)
        require(lea[:3] == bytes.fromhex("488d15"), "ordinary formatting reference")
        pieces.add(relative(lea, 3, loc + 7))
    template, = pieces
    require(read(image, template, 2) == b"\xc0\0", "single field template")

    # AccessError Debug is a tail call with the literal type name. Its sysroot
    # object has a different extent, so it is only an address witness here.
    candidates = []
    for va, end in frames.items():
        if end != va + 25:
            continue
        body = read(image, va, 25)
        if (body[:14] != bytes.fromhex("488b3e488b4608488b4018488d35") or
                body[18:] != bytes.fromhex("ba0b000000ffe0")):
            continue
        name = relative(body, 14, va + 18)
        if read(image, name, 11) == b"AccessError":
            candidates.append(va)
    access_fmt, = candidates
    std = json.loads((STD / "census.json").read_bytes())
    dests = {"access_fmt": access_fmt, "register": links[register_slot],
             "borrow_fmt": next(va for role, _, _, va, _ in base["FUNCTIONS"] if role == "borrow_display")}
    for key in ("panic_fmt", "formatter_pad"):
        suffix, _ = base["GOT"][key]
        record, = [r for r in std["records"] if r["symbol"].endswith(suffix)]
        va = record["start"]
        require(sha(read(image, va, frames[va] - va)) == record["target_body_sha256"], "std census " + key)
        dests[key] = va
    bindings = {"tls": tls["tpoff"], "destroy": destroy}
    for key, dest in dests.items():
        slot, = [s for s, a in got_links.items() if a == dest]
        bindings[key] = slot
    require(bindings["register"] == register_slot, "registrar GOT")
    formats = {}
    for role, crate, marker, va, roles in base["FUNCTIONS"][2:]:
        if "format" not in roles:
            continue
        obj = objects[crate]
        symbol = obj.function(marker)
        fmt = obj.rels(symbol[2])[roles.index("format")][3]
        literal = obj.symbol_bytes(fmt)
        require(literal == base["FORMATS"][va], "sysroot literal")
        if literal == b"\xc0\0":
            formats[role] = template
        else:
            require(pool.count(literal) == 1, "unique format")
            formats[role] = data["address"] + pool.index(literal)
    return dict(symbols=bindings, got_targets=dests, formats=formats, tls_site=site, template_sites=sites)


def link(source, va, fields, move=None):
    output = bytearray(source)
    for f in fields:
        off, kind = f["offset"], f["kind"]
        address = f["address"] + (8 if off == move else 0)
        require(output[off:off+4] == bytes(4) and f["addend"] == -4, "source RELA")
        if kind == 22:
            require(output[off-3:off] == bytes.fromhex("488b1d"), "initial-exec mov to rbx")
            output[off-3:off] = bytes.fromhex("48c7c3")
            value = address
        else:
            require(kind in (2, 9), "PC32 or GOTPCREL")
            value = address + f["addend"] - (va + off)
        struct.pack_into("<i", output, off, value)
    return bytes(output)


def rebuild(work):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == base["DIGEST"], "node 115")
    objects, libraries = base["build"](work)
    tls = base["tls_template"](image, objects["identity"])
    frames = {f["start"]: f["end"] for f in base["fde_extents"](image)[1] if f["section"] == ".text"}
    anchors = placements(image, frames, tls, objects)
    archive, records = bytearray(), []
    for role, crate, marker, va, roles in base["FUNCTIONS"][2:]:
        obj = objects[crate]
        sym = obj.function(marker)
        source = obj.symbol_bytes(sym)
        fields = []
        for key, (off, kind, add, label) in zip(roles, obj.rels(sym[2]), strict=True):
            name = label[0] or obj.secs[label[2]]["name"]
            if key in base["GOT"]:
                require(kind == 9 and name.endswith(base["GOT"][key][0]), key)
            elif key == "destroy":
                require(kind == 2 and "5eager7destroy" in name, key)
            elif key == "tls":
                require(kind == 22 and "__RUST_STD_INTERNAL_VAL" in name, key)
            else:
                require(key == "format" and kind == 2, key)
            address = anchors["formats"][role] if key == "format" else anchors["symbols"][key]
            fields.append(dict(role=key, symbol=name, offset=off, kind=kind, addend=add, address=address))
        linked = link(source, va, fields)
        require(len(linked) == frames[va] - va and linked == read(image, va, len(linked)), role)
        wrong = [sum(x != y for x, y in zip(linked, link(source, va, fields, f["offset"]), strict=True))
                 for f in fields]
        require(all(wrong), "misbound operand")
        records.append(dict(id=f"node115-held-identity-{va:x}", role=role, symbol=sym[0], start=va, end=frames[va],
                            offset=len(archive), sha256=sha(linked), unlinked_sha256=sha(source), fields=fields,
                            before_raw_equal_bytes=sum(x == y for x, y in zip(source, linked, strict=True)),
                            shifted_field_mismatches=wrong))
        archive.extend(linked)
    checked_parent(work)
    report = dict(target_sha256=sha(image), libraries=libraries, anchors=anchors, records=records)
    return {"linked-code.bin": bytes(archive), "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        result = rebuild(Path(tmp))
    for name, raw in result.items():
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / name).write_bytes(raw)
        else:
            require(raw == (HERE / name).read_bytes(), "replay mismatch " + name)
        print(sha(raw), name)
