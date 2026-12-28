"""Compare emitted functions, unwind tables and references against node #115."""
import json
import struct
import sys
import tomllib

from vectors import AGENT, MULTI, BUILD, HERE, TARGET, model, require

sys.path.insert(0, str(HERE.with_name("RE-005-node115-domain-separator")))
from compare import LOCK, Object, ROOT, bind, portable, read, reject, resume, sha
from foundation_lsda_call_site import decode_lsda
import byte_progress

BODIES = {
    AGENT: ("5agent17h", 1094, 22, "Action", 0x36b1600, 0x79dbe4, 0x6468d80, 0x6468c58, 0x36db6a0, 0x3713ab0),
    MULTI: ("5multi17h", 1036, 20, "Multi", 0x3c27530, 0x7bc44d, 0x6478158, 0x6476860, 0x3d0aa30, 0x3d17ca0),
}
PRIOR = {
    0x141e080: "grow_one", 0x5cda910: "Hasher$GT$6update", 0x5cdad40: "Hasher$GT$8finalize",
    0x635de30: "_rjem_sdallocx", 0x6355830: "_rjem_malloc", 0x43bd910: "do_reserve_and_handle",
    0x1680c30: "13unwrap_failed", 0x141e264: "12handle_error", 0x1680cab: "16panic_in_cleanup",
}
DROP = "drop_in_place$LT$rmp_serde..encode..Error$GT$"
DEBUG = "rmp_serde..encode..Error$u20$as$u20$core..fmt..Debug$GT$3fmt"
PANIC = b"called `Result::unwrap()` on an `Err` value"


def tables(image):
    _, fdes = model.eh_frame_records(image.blob, image.sections)
    section = image.named[".gcc_except_table"]
    raw = read(image, section["address"], section["size"])
    result = {}
    for va in BODIES:
        fde, = [r for r in fdes if r["start"] == va]
        result[va] = dict(fde, **decode_lsda(raw, fde["lsda"], section["address"]))
    return result


def dependencies(image):
    rows = json.loads((ROOT/"research/byte-windows.json").read_bytes())["windows"]
    deps = {}
    for row in rows:
        va = row["start"]
        if va in PRIOR:
            lo, end = image.exact_fde(va)
            require(row["target"] == "node115" and row["end"] == end and
                    row["target_body_sha256"] == sha(read(image, va, end-lo)), "helper FDE")
            deps[va] = row["id"]
    require(deps.keys() == PRIOR.keys(), "missing helper")
    return deps


def symbol(rel):
    return rel["symbol"] or rel["section"].removeprefix(".text.")


def edge(image, addr, fragment, rel):
    require(fragment in symbol(rel), ("unexpected symbol", symbol(rel)))
    lo, end = image.exact_fde(addr)
    return dict(start=lo, end=end, sha256=sha(read(image, lo, end-lo)))


def data(image, obj, va, sec, dest):
    literal, vtable, loc, drop, fmt = BODIES[va][5:]
    raw = obj.bytes(sec)
    if dest == literal:
        require(raw == read(image, dest, len(raw)) == PANIC, "unwrap literal")
        return dict(literal=raw.decode())
    refs = list(obj.relocs(sec))
    require(all(r["kind"] == 1 and r["value"] == 0 for r in refs), "absolute pointer")
    if dest == vtable:
        require(raw == read(image, dest, 32) == struct.pack("<4Q", 0, 24, 8, 0), "vtable layout")
        for r, (off, addr, frag) in zip(refs, [(0, drop, DROP), (24, fmt, DEBUG)], strict=True):
            require((r["offset"], r["addend"]) == (off, 0)
                    and image.relative()[dest+off] == addr, "error vtable slot")
            r["target"] = edge(image, addr, frag, r)
        return dict(size=24, align=8, pointers=refs)
    require(dest == loc and len(raw) == 24 and raw[:8] == bytes(8), "Location")
    origin = image.location(loc, image.relative())
    require(origin == ("l1/src/action/rmp_signable.rs", 14, 55), "target source")
    ref, = refs
    n, line, col = struct.unpack("<QII", raw[8:])
    file = obj.bytes(ref["section"])[ref["addend"]:][:n].decode()
    text = (HERE/"driver.rs").read_text(encoding="utf-8").splitlines()[line-1]
    require(ref["offset"] == 0 and file == str((HERE/"driver.rs").relative_to(ROOT))
            and text[col-1:].startswith("unwrap()"), "source call site")
    return dict(target_location=origin, source_location=(file, line, col))


def inspect(image, obj, name, va, tab, deps, external):
    _, length, count, kind, serializer, *_, drop, fmt = BODIES[va]
    lo, end = image.exact_fde(va)
    body, target = obj.bytes(name), read(image, va, end-lo)
    refs = list(obj.relocs(name))
    require((len(target), len(refs)) == (length, count), ("extent or relocation count", len(refs)))
    lsda = obj.bytes(name.replace(".text.", ".gcc_except_table."))
    header = tab["header"]
    used = header["call_site_table_offset"] + header["call_site_table_length"]
    require(header["ttype_encoding"] == 0x9b and header["ttype_offset"] + 3 == (used+5)//4*4
            and lsda[used:] == b"\x7f" + bytes(len(lsda)-used-1), "negative filter list")
    require(tab["end"] == end and len(lsda) == header["ttype_offset"] + 7 and
            read(image, tab["lsda"], len(lsda)) == lsda, ("LSDA", len(lsda), used))
    for r in refs:
        off = r["offset"]
        require(r["addend"] == -4 and r["value"] == 0, "relocation form")
        dest = va + off + 4 + struct.unpack_from("<i", target, off)[0]
        r["destination"] = dest
        if r["kind"] == 2:
            require(body[off-2] == 0x8d, "lea")
            r["data"] = data(image, obj, va, r["section"], dest)
            continue
        direct = r["kind"] == 4
        require((direct and body[off-1] == 0xe8) or
                (r["kind"] == 9 and body[off-2:off] == b"\xff\x15"), "call encoding")
        if dest in external:
            require(not direct and external[dest] == symbol(r) == "memcpy", "dynamic memcpy")
        elif dest == 0x63f0a50:
            require(direct and symbol(r) == "_Unwind_Resume", "PLT")
            r["slot"] = resume(image)
        elif dest in (serializer, drop):
            require(direct, "direct helper")
            frag = "signing.."+kind+"$u20$as$u20$serde..ser..Serialize$GT$9serialize" if dest == serializer else DROP
            r["target"] = edge(image, dest, frag, r)
        else:
            bound = dest if direct else image.relative()[dest]
            require(bound in PRIOR and PRIOR[bound] in symbol(r), "registered dependency")
            r.update(callee=bound, prior_window=deps[bound])
    require({r["destination"] for r in refs if "data" in r} == set(BODIES[va][5:8]), "data references")
    require([r["destination"] for r in refs if "target" in r] == [serializer, drop], "direct references")
    bind(body, target, va, refs)
    compare = byte_progress.compare(body, target, refs)
    require(compare["relocation_qualified"], "non-relocation mismatch")
    altered = bytearray(body)
    altered[0] ^= 1
    reject(bind, altered, target, va, refs)
    for r in refs:
        r["destination"] += 1
        reject(bind, body, target, va, refs)
        r["destination"] -= 1
    return dict(start=va, end=end, target_hex=target.hex(), target_body_sha256=sha(target),
                source_body_sha256=sha(body), symbol=name[6:], target_table=tab, lsda_hex=lsda.hex(),
                relocations=refs, comparison=compare)


def extract(image, folder, tabs, deps):
    objects = [Object(f) for f in sorted(folder.glob("signing.signing.*rcgu.o"))]
    external = model.glob_dat_names(image)
    records, source, helpers = [], b"", set()
    for va, (fragment, length, *_) in BODIES.items():
        (obj, name), = [x for o in objects for x in o.candidates(fragment, length, va)]
        row = inspect(image, obj, name, va, tabs[va], deps, external)
        row["source_offset"] = len(source)
        records.append(row)
        source += obj.bytes(name)
        helpers.update(r["callee"] for r in row["relocations"] if "callee" in r)
    require(helpers == PRIOR.keys(), "dependency coverage")
    packages = tomllib.loads(LOCK.read_text(encoding="utf-8"))["package"]
    versions = {p["name"]: [p["version"], p["checksum"]] for p in packages
                if p["name"] in ("ethers-core", "serde", "rmp-serde", "tikv-jemallocator", "tiny-keccak")}
    meta = dict(target_sha256=TARGET, lock_sha256=sha(LOCK.read_bytes()), packages=versions, records=records)
    return {"records.json": json.dumps(meta, indent=2)+"\n", "rebuilt.hex": source.hex()+"\n"}


def main():
    im = model.load_image(expected=TARGET)
    tabs, deps = tables(im), dependencies(im)
    one, two = [extract(im, BUILD/str(i), tabs, deps) for i in (1, 2)]
    require(one == two, "different ThinLTO builds")
    print(HERE.name, TARGET)
    for name, data in one.items():
        file = HERE/name
        if sys.argv[1:] == ["--write"]:
            file.write_text(data, encoding="utf-8")
        require(portable(data) == portable(file.read_text(encoding="utf-8")), "stale "+name)
        print(name, sha(file.read_bytes()))
    for r in json.loads(one["records.json"])["records"]:
        c = r["comparison"]
        print(hex(r["start"]), c["raw_equal_bytes"], "/", c["bytes"], "raw,",
              c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"], "unmasked,",
              len(r["relocations"]), "fields,", len(r["lsda_hex"])//2, "LSDA bytes")
    print("Two matching links, nine prior callees, two serializers, two vtables and two Location differences")
    print("Rejected two opcode mutations and 42 shifted destinations")


if __name__ == "__main__":
    main()
