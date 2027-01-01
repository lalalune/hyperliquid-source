"""Check the recovery wrapper and the linked verification and error helpers."""
import json
import struct
import sys
import tomllib

from traces import BUILD, HERE, ROOT, TARGET, CURVE, CELL, INIT, STATIC, CONVERT, model, require, sha

sys.path.insert(0, str(HERE.with_name("RE-005-node115-domain-separator")))
from compare import LOCK, Object, bind, portable, read, reject, resume
import byte_progress

VENDOR = "vendored-crates"
CONSTRUCT = 0x14cc260
VIRTUAL = 0x63fa348
# Includes the two entries already credited elsewhere. Slot order distinguishes
# equal-length bodies and prevents selecting a candidate by resemblance alone.
ERROR_METHODS = (0x14cb6f0, 0x14cb580, 0x14cb9b0, 0x14cbbd0, 0x14cbce0, 0x14cb8c0)
ONCE_METHODS = (0x1536fe0, 0x1534050)
BODIES = {
    CURVE: ("7signing5curve17h", 1247, 16, None),
    INIT: ("17verification_only17h", 137, 9, VENDOR),
    0x5c4de70: ("LayoutErrorNtNt", 25, 1, "rust-core"),
    0x1536fe0: ("6FnOnce40call_once", 51, 3, "rust-core"),
    0x1534050: ("4Once15call_once_force", 51, 3, "rust-std"),
    CONVERT: ("anyhow..Error$GT$4from17h", 45, 2, VENDOR),
    CONSTRUCT: ("anyhow..Error$GT$9construct17h", 158, 6, VENDOR),
    0x14cb6f0: ("11object_drop17h", 72, 4, VENDOR),
    0x14cb580: ("10object_ref17h", 12, 1, VENDOR),
    0x14cb9b0: ("12object_boxed17h", 11, 1, VENDOR),
    0x14cbbd0: ("15object_downcast17h", 33, 1, VENDOR),
    0x14cbce0: ("17object_drop_front17h", 72, 4, VENDOR),
    0x14cb8c0: ("12no_backtrace17h", 3, 0, VENDOR),
}
EXISTING = set(ERROR_METHODS[4:])
HELPERS = {
    0x632b660: "_ecdsa_recoverable_signature_parse_compact", 0x632b7b0: "_ecdsa_recover",
    0x632b480: "_ec_pubkey_serialize", 0x632b2f0: "_context_preallocated_size",
    0x632b380: "_context_preallocated_create", 0x6355830: "_rjem_malloc",
    0x63577f0: "_rjem_mallocx", 0x635de30: "_rjem_sdallocx", 0x141e251: "handle_alloc_error",
    0x1680c30: "13unwrap_failed", 0x1680c10: "13unwrap_failed", 0x5c9d1a0: "panic_poisoned",
    0x5cda910: "Hasher$GT$6update", 0x5cdad40: "Hasher$GT$8finalize",
    0x5c87d50: "Once4call", 0x5c8afb0: "Backtrace7capture", 0x1680cab: "panic_in_cleanup",
    0x1553950: "lazy_lock..LazyLock",
}
LITERALS = {0x944e48: b"LayoutError", 0x944e53: b"called `Result::unwrap()` on an `Err` value"}
LOCATIONS = {
    0x63fd6c0: ("library/std/src/sync/once.rs", 219, 20),
    0x63fd700: ("library/std/src/sync/once.rs", 219, 49),
    0x64c1d10: ("secp256k1-0.29.0/src/context.rs", 204, 73),
}
SYS = "rustsecp256k1_v0_10_0_"
CARGO = ROOT/"src/node115-consensus"
VENDOR_DIR = CARGO/"vendor"
NATIVE = BUILD.parent/"curve-locked/target/x86_64-unknown-linux-gnu/release/build"


def symbol(r):
    return r["symbol"] or r["section"].removeprefix(".text.").removeprefix("unlikely.")


def definition(objects, fragment, size):
    result = []
    for obj in objects:
        for start, info, _, idx, value, length in obj.symbols:
            if info & 15 != 2 or value or length != size:
                continue
            name = obj.secs[idx]["name"]
            if not name.startswith(".text.") or fragment not in name:
                continue
            sym = obj.bytes(".strtab")[start:].split(b"\0", 1)[0].decode()
            require(name.removeprefix(".text.").removeprefix("unlikely.") == sym and
                    len(obj.bytes(name)) == size, "STT_FUNC section")
            result.append((obj, name, sym))
    match, = result
    return match


# These four helpers had no registered window at c9225d025. Pin the
# whole target FDE independently, even when another packet later adds it.
TARGET_ONLY = {
    0x14cb8c0: (3, "251447ee91a9067dcd6ab96703133f617565974cd6c4819021760c4688c91abf"),
    0x14cbce0: (72, "7690e3bd6b86e7562c427171373ff05aacfef0bf8eb730c8de673b9d5d218092"),
    0x1553950: (316, "eeb1da81585bd68acad2367e3e6df0c57234990415f2c90ca77d95e1894469dc"),
    0x141e251: (19, "8443a2a6c5074055f5abdf1b4b2041c6434ff00ba23ebfcb33a91176170035b9"),
}


def prior(image):
    registry = json.loads((ROOT/"research/byte-windows.json").read_bytes())
    expected = HELPERS.keys() | EXISTING | {0x5c4e440, 0x5c4e3c0}
    ids = {}
    for row in registry["windows"]:
        if row["start"] not in expected:
            continue
        start, end = image.exact_fde(row["start"])
        require(row["target"] == "node115" and row["end"] == end and
                row["target_body_sha256"] == sha(read(image, start, end-start)), "prior helper")
        ids[start] = row["id"]
    for va, (length, digest) in TARGET_ONLY.items():
        require(image.exact_fde(va) == (va, va+length) and
                sha(read(image, va, length)) == digest, "unregistered helper")
        ids[va] = dict(start=va, end=va+length, target_body_sha256=digest)
    require(ids.keys() == expected, "helper records")
    return ids


def pointers(image, obj, sec, address, indices):
    raw = obj.bytes(sec)
    require(raw == read(image, address, len(raw)), "data bytes")
    rels = list(obj.relocs(sec))
    require([r["offset"] for r in rels] == list(indices), "pointer offsets")
    for r in rels:
        require((r["kind"], r["addend"], r["value"]) == (1, 0, 0), "R_X86_64_64")
        r["destination"] = image.relative()[address+r["offset"]]
    return dict(bytes_hex=raw.hex(), pointers=rels)


def no_precomp(image, ids):
    file, = NATIVE.glob("secp256k1-sys-*/out/*-secp256k1.o")
    obj = Object(file)
    require(image.relative()[0x64df9d0] == 0x64ffaa0, "context_no_precomp slot")
    cell = pointers(image, obj, ".data.rel.local."+SYS+"context_no_precomp", 0x64ffaa0, [0])
    ref, = cell["pointers"]
    require(ref["destination"] == STATIC and ref["section"] == ".data.rel.ro."+SYS+"context_static_",
            "opaque context")
    state = pointers(image, obj, ref["section"], STATIC, [168, 184])
    require(len(bytes.fromhex(state["bytes_hex"])) == 208, "context length")
    for r, dest, name in zip(state["pointers"], [0x5c4e440, 0x5c4e3c0], ["illegal", "error"], strict=True):
        require(r["destination"] == dest and r["symbol"] == SYS+"default_"+name+"_callback_fn",
                "C callback")
        r["prior_window"] = ids[dest]
    return dict(cell=cell, state=state)


def check_dispatch(rel, name, table):
    labels = []
    for i, (r, disp) in enumerate(zip(rel, struct.unpack("<29i", table), strict=True)):
        require((r["kind"], r["offset"], r["section"], r["value"]) == (2, 4*i, name, 0), "case rel")
        offset = r["addend"]-4*i
        require(0 <= offset < 1247 and offset == 0x466818 + disp - CURVE, "case landing")
        labels.append(offset)
    require(len(set(labels)) == 3 and labels[0] == labels[27] and labels[1] == labels[28]
            and len(set(labels[2:27])) == 1, "ID cases")
    return labels


def error_table(image, obj, sec, dest):
    boxed = dest == 0x63fa140
    require(boxed or dest == 0x63f9510, "error table address")
    indices = ([0] if boxed else []) + list(range(24, 88, 8))
    table = pointers(image, obj, sec, dest, indices)
    require(len(obj.bytes(sec)) == 88 and struct.unpack_from("<QQ", obj.bytes(sec), 8)
            == ((64, 8) if boxed else (8, 4)), "error table layout")
    for r in table["pointers"]:
        addr = r["destination"]
        if r["offset"] == 40:
            require(addr == dest - 32, "Display table")
            nested = pointers(image, obj, r["section"], addr, [0, 24] if boxed else [24])
            require(nested["pointers"][-1]["destination"] == image.relative()[dest+32], "Display")
            if boxed:
                require(nested["pointers"][0]["destination"] == image.relative()[dest], "drop")
            r["display"] = nested
        else:
            r["target_end"] = image.exact_fde(addr)[1]
    return table


def inspect_data(image, obj, name, r, chosen):
    dest, sec = r["destination"], r["section"]
    if dest == VIRTUAL:
        sec = ".data.rel.ro."+r["symbol"]
        obj = next(o for o, _, _ in chosen.values() if sec in o.names)
    raw = obj.bytes(sec)
    if dest in LITERALS:
        require(raw == read(image, dest, len(raw)) == LITERALS[dest], "literal")
        return dict(text=raw.decode())
    if dest in LOCATIONS:
        require(len(raw) == 24 and raw[:8] == bytes(8), "location layout")
        n, line, col = struct.unpack_from("<QII", raw, 8)
        ref, = obj.relocs(sec)
        require((ref["kind"], ref["offset"], ref["value"]) == (1, 0, 0), "file pointer")
        file = obj.bytes(ref["section"])[ref["addend"]:][:n].decode()
        size, y, x = struct.unpack("<QII", read(image, dest+8, 16))
        path = read(image, image.relative()[dest], size).decode()
        suffix, a, b = LOCATIONS[dest]
        require((line, col) == (y, x) == (a, b) and file.endswith(suffix) and path.endswith(suffix)
                and (file == path) == (dest != 0x64c1d10), "source location")
        return dict(suffix=suffix, line=line, column=col, paths_equal=file == path)
    if dest == 0x466818:
        require(raw == bytes(116), "dispatch table extent")
        table, rel = read(image, dest, len(raw)), list(obj.relocs(sec))
        offsets = check_dispatch(rel, name, table)
        for i in range(29):
            trial = bytearray(table)
            trial[4*i] ^= 1
            reject(check_dispatch, rel, name, trial)
        return dict(target_hex=table.hex(), relocations=rel, offsets=offsets)
    if dest == 0x451ef0:
        require(r["symbol"].startswith(".LCPI") and len(raw) >= 16, "type identifier")
        value = read(image, dest, 16)
        return dict(source_type_id=raw[:16].hex(), target_type_id=value.hex(), equal=raw[:16] == value)
    if dest in (0x63f9510, 0x63fa140):
        return error_table(image, obj, sec, dest)
    indices, targets, length = {
        CELL: ([0], [INIT], 16), 0x63fd698: ([24, 32], ONCE_METHODS, 40),
        VIRTUAL: (range(0, 48, 8), ERROR_METHODS, 48), 0x64c1cf0: ([24], [0x5c4de70], 32)
    }[dest]
    require(len(raw) == length, "static extent")
    data = pointers(image, obj, sec, dest, indices)
    for ref, target in zip(data["pointers"], targets, strict=True):
        require(ref["destination"] == target and symbol(ref) == chosen[target][2], "function table")
    return data


def extract(image, directory, ids, fdes, context):
    objects = [Object(f) for f in sorted(directory.glob("replay.*rcgu.o"))
               if f.name.startswith(("replay.signing.", "replay.secp256k1-"))]
    chosen = {va: definition(objects, fragment, n) for va, (fragment, n, *_) in BODIES.items()}
    external = model.glob_dat_names(image)
    records, old, source, used = [], [], b"", set()
    for va, (obj, name, sym) in chosen.items():
        start, end = image.exact_fde(va)
        body, target = obj.bytes(name), read(image, va, end-start)
        rels = list(obj.relocs(name)) if ".rela"+name in obj.names else []
        require((len(target), len(rels)) == BODIES[va][1:3], "exact body and relocations")
        for r in rels:
            pos = r["offset"]
            require(r["value"] == 0 and r["addend"] ==
                    (4 if va == CURVE and pos in (0x1dc, 0x4b5) else -4), "addend or offset")
            dest = va + pos + struct.unpack_from("<i", target, pos)[0] - r["addend"]
            r["destination"] = dest
            if r["kind"] == 2:
                r["data"] = inspect_data(image, obj, name, r, chosen)
                continue
            require(r["kind"] in (4, 9), "unsupported reference")
            if dest in external:
                require(r["kind"] == 9 and external[dest] == symbol(r) == "memcpy", "dynamic import")
            elif dest == 0x63f0a50:
                require(r["kind"] == 4 and symbol(r) == "_Unwind_Resume", "PLT")
                r["slot"] = resume(image)
            elif dest == 0x64df9d0:
                require(r["kind"] == 9 and symbol(r) == SYS+"context_no_precomp", "context")
                r["static"] = STATIC
            else:
                bound = image.relative()[dest] if r["kind"] == 9 else dest
                r["callee"] = bound
                if bound in chosen:
                    require(symbol(r) == chosen[bound][2], "local call")
                else:
                    require(HELPERS[bound] in symbol(r), "prior edge")
                    r["helper_fde" if bound in TARGET_ONLY else "prior_window"] = ids[bound]
                    used.add(bound)
        bind(body, target, va, rels)
        result = byte_progress.compare(body, target, rels)
        require(result["relocation_qualified"], "non-relocation mismatch")
        trial = bytearray(body)
        trial[0] ^= 1
        reject(bind, trial, target, va, rels)
        for r in rels:
            r["destination"] += 1
            reject(bind, body, target, va, rels)
            r["destination"] -= 1
        row = dict(start=va, end=end, target_hex=target.hex(), target_body_sha256=sha(target),
                   source_body_sha256=sha(body), dependency=BODIES[va][3], symbol=sym,
                   relocations=rels, comparison=result)
        fde = fdes[va]
        lsda = ".gcc_except_table."+sym
        require((lsda in obj.names) == (fde["lsda"] is not None), "exception table presence")
        if lsda in obj.names:
            data = obj.bytes(lsda)
            require(data == read(image, fde["lsda"], len(data)), "LSDA mismatch")
            row.update(lsda_address=fde["lsda"], lsda_hex=data.hex())
        if va in EXISTING:
            old.append(dict(row, helper_fde=ids[va], source_hex=body.hex()))
        else:
            row["source_offset"] = len(source)
            records.append(row)
            source += body
    require(used == HELPERS.keys(), "dependency coverage")
    packages = tomllib.loads(LOCK.read_text())["package"]
    versions = {p["name"]: [p["version"], p["checksum"]] for p in packages
                if p["name"] in ("ethers-core", "anyhow", "tikv-jemallocator", "tiny-keccak")}
    vendor = {f: sha((VENDOR_DIR/f).read_bytes()) for f in [
        "secp256k1-0.29.0/src/context.rs", "secp256k1-0.29.0/src/ecdsa/recovery.rs",
        "secp256k1-0.29.0/src/lib.rs", "secp256k1-sys-0.10.0/depend/secp256k1/src/secp256k1.c",
    ]}
    data = dict(target_sha256=TARGET, packages=versions, sv1_lock_sha256=sha(LOCK.read_bytes()),
                vendor=vendor, no_precomp=context, records=records, cross_checks=old)
    return {"records.json": json.dumps(data, indent=2, sort_keys=True)+"\n", "rebuilt.hex": source.hex()+"\n"}


def main():
    image = model.load_image(expected=TARGET)
    ids = prior(image)
    context = no_precomp(image, ids)
    _, records = model.eh_frame_records(image.blob, image.sections)
    fdes = {r["start"]: r for r in records if r["start"] in BODIES}
    require(image.relative()[0x64e0ad8] == CURVE, "entry slot")
    for site in [0x36aae79, 0x421becf, 0x3d385bb]:
        opcode, disp = struct.unpack("<2si", read(image, site, 6))
        require(opcode == b"\xff\x15" and site+6+disp == 0x64e0ad8, "action call")
    builds = [extract(image, BUILD/str(i), ids, fdes, context) for i in (1, 2)]
    require(builds[0] == builds[1], "different links")
    print(HERE.name, TARGET)
    for name, text in builds[0].items():
        path = HERE/name
        if sys.argv[1:] == ["--write"]:
            path.write_text(text)
        require(portable(text) == portable(path.read_text()), "stale "+name)
        print(name, sha(path.read_bytes()))
    rows = json.loads(builds[0]["records.json"])["records"]
    for row in rows:
        c = row["comparison"]
        print(hex(row["start"]), c["raw_equal_bytes"], "/", c["bytes"], "raw,",
              c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"], "unmasked,",
              len(row["relocations"]), "fields,", len(row.get("lsda_hex", ""))//2, "LSDA bytes")
    print("Two links, three action references, all 29 table entries and two previous error methods")
    print("Rejected", len(BODIES), "opcode mutations,", sum(b[2] for b in BODIES.values()),
          "shifted destinations and 29 altered jump entries")
    print("Downcast data", rows[-1]["relocations"][0]["data"])


if __name__ == "__main__":
    main()
