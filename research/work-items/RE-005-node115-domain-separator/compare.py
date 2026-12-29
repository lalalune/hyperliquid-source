"""Six dependency FDEs for the #115 typed signing domain. Read ELF as data."""
from pathlib import Path
import json
import re
import struct
import sys
import tomllib

from domains import HERE, ROOT, TARGET, ENTRY, model, require, sha
import byte_progress

BUILD = ROOT/"work/action-wire-115/domain-proof"
LOCK = HERE.with_name("RE-002-node115-thinlto-std-vendor-census")/"sv1/Cargo.lock"
BODIES = {
    ENTRY: ("ethers_core", "12EIP712Domain9separator", 3523, 57, "vendored-crates"),
    0x169e350: ("ethabi", "encoder6encode17h", 587, 21, "vendored-crates"),
    0x169bf30: ("ethabi", "SpecFromIterNested", 602, 10, "rust-alloc"),
    0x16a0370: ("ethers_core", "drop_in_place$LT$ethabi..token..token..Token", 401, 13, "rust-core"),
    0x16a1440: ("ethers_core", "drop_in_place$LT$ethabi..token..token..Token", 401, 13, "rust-core"),
    0x16a0590: ("ethers_core", "drop_in_place$LT$alloc..vec..Vec$LT$ethabi..token", 192, 6, "rust-core"),
}
# Destination -> semantic fragment, confirmed by a separate registered #115 FDE.
HELPERS = {
    0x169c190: "SpecFromIterNested", 0x169c590: "drop_in_place$LT$ethabi..encoder..Mediate",
    0x169c7c0: "Vec$LT$ethabi..encoder..Mediate", 0x169dbf0: "Vec$LT$ethabi..encoder..Mediate",
    0x169e1d0: "encode_head_tail_append", 0x169e650: "Mediate8head_len", 0x169e6d0: "Mediate8tail_len",
    0x16a0900: "do_reserve_and_handle", 0x169c900: "grow_one",
    0x1680cab: "16panic_in_cleanup", 0x1680e80: "9panic_fmt", 0x141e264: "12handle_error",
    0x5cda910: "Hasher$GT$6update", 0x5cdad40: "Hasher$GT$8finalize",
    0x6355830: "_rjem_malloc", 0x635de30: "_rjem_sdallocx",
    0x1681da0: "panic_const_add_overflow",
}
LOCATIONS = {
    0x6408cd0: ("library/alloc/src/vec/spec_from_iter_nested.rs", 57, 18),
    0x6408dd0: ("ethabi/src/encoder.rs", 113, 65),
    0x6408de8: ("ethabi/src/encoder.rs", 113, 90),
    0x6408db8: ("ethabi/src/encoder.rs", 115, 41),
}
LITERALS = {0x47b7f9: b"address verifyingContract", 0x47b600: b"capacity overflow"}
TABLES = {0x47b7bc: 0x16a0370, 0x47b8f4: 0x16a1440}


def read(image, addr, count):
    off = image.offset(addr)
    return image.blob[off:off+count]


class Object:
    def __init__(self, path):
        self.path = path
        self.blob = path.read_bytes()
        self.secs = model.sections(self.blob)
        self.names = {s["name"]: i for i, s in enumerate(self.secs)}
        self.symbols = list(struct.iter_unpack("<IBBHQQ", self.bytes(".symtab")))

    def bytes(self, name):
        sec = self.secs[self.names[name]]
        return self.blob[sec["offset"]:sec["offset"]+sec["size"]]

    def relocs(self, name):
        strings = self.bytes(".strtab")
        for offset, info, addend in struct.iter_unpack("<QQq", self.bytes(".rela"+name)):
            start, _, _, idx, value, _ = self.symbols[info >> 32]
            yield dict(offset=offset, kind=info & 0xffffffff, addend=addend, value=value,
                       section=self.secs[idx]["name"], symbol=strings[start:].split(b"\0", 1)[0].decode())

    def candidates(self, fragment, size, va):
        for start, info, _, idx, value, length in self.symbols:
            if info & 15 != 2 or value or length != size:
                continue
            name = self.secs[idx]["name"]
            if not name.startswith(".text.") or fragment not in name:
                continue
            if va in TABLES.values() and (".llvm." in name) != (va == 0x16a1440):
                continue
            require(len(self.bytes(name)) == size and self.bytes(".strtab")[start:].split(b"\0", 1)[0]
                    == name[6:].encode(), "STT_FUNC section")
            yield self, name


def resume(image):
    require(read(image, 0x63f0a50, 2) == b"\xff\x25", "PLT jump")
    ptr = 0x63f0a56 + struct.unpack("<i", read(image, 0x63f0a52, 4))[0]
    sec = image.named[".rela.plt"]
    rows = struct.iter_unpack("<QQq", read(image, sec["address"], sec["size"]))
    info, = [i for p, i, a in rows if p == ptr and not a]
    sym = image.named[".dynsym"]["address"] + 24*(info >> 32)
    name = image.named[".dynstr"]["address"] + struct.unpack("<I", read(image, sym, 4))[0]
    require(info & 0xffffffff == 7 and read(image, name, 15) == b"_Unwind_Resume\0", "PLT name")
    return ptr


def validate_table(obj, sec, name, va, target):
    rel = list(obj.relocs(sec))
    require(obj.bytes(sec) == bytes(36) and len(rel) == 9, "table extent")
    offsets = []
    for i, (r, disp) in enumerate(zip(rel, struct.unpack("<9i", target), strict=True)):
        require((r["section"], r["kind"], r["offset"], r["value"]) == (name, 2, 4*i, 0), "table field")
        pos = r["addend"] - 4*i
        require(0 <= pos < 401 and pos == disp + TABLE_ADDRESS[va] - va, "table target")
        offsets.append(pos)
    return dict(relocations=rel, target_hex=target.hex(), relative_targets=offsets)


TABLE_ADDRESS = {v: k for k, v in TABLES.items()}


def data_reference(image, obj, sec, name, va, address):
    raw = obj.bytes(sec)
    if address in LITERALS:
        require(raw == LITERALS[address] == read(image, address, len(raw)), "literal")
        return dict(literal=raw.decode())
    if address in TABLES:
        require(TABLES[address] == va, "table owner")
        table = read(image, address, 36)
        for i in range(9):
            changed = bytearray(table)
            changed[i*4] ^= 1
            reject(validate_table, obj, sec, name, va, changed)
        return validate_table(obj, sec, name, va, table)
    suffix, line, col = LOCATIONS[address]
    require(len(raw) == 24 and raw[:8] == bytes(8), "object location")
    size, y, x = struct.unpack("<QII", raw[8:])
    rel, = obj.relocs(sec)
    require((rel["kind"], rel["offset"], rel["value"]) == (1, 0, 0), "file address")
    file = obj.bytes(rel["section"])[rel["addend"]:][:size]
    path, a, b = image.location(address, image.relative())
    require((y, x) == (a, b) == (line, col) and path.endswith(suffix)
            and len(file) == size and file.decode().replace("ethabi-18.0.0/", "ethabi/").endswith(suffix),
            "location name or coordinates")
    target_size = struct.unpack("<Q", read(image, address+8, 8))[0]
    same = file == read(image, image.relative()[address], target_size)
    require(same == suffix.startswith("library/"), "path classification")
    return dict(file_suffix=suffix, line=y, column=x, same_path_bytes=same, target_size=target_size)


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted mutation")


def bind(body, target, va, fields):
    fixed = bytearray(body)
    for r in fields:
        pos = r["offset"]
        require(fixed[pos:pos+4] == bytes(4), "object relocation field")
        struct.pack_into("<i", fixed, pos, r["destination"] + r["addend"] - (va + pos))
    require(fixed == target, "binding")


def dependencies(image):
    registry = json.loads((ROOT/"research/byte-windows.json").read_bytes())
    windows = {r["start"]: r for r in registry["windows"] if r["start"] in HELPERS}
    require(windows.keys() == HELPERS.keys(), "helper inventory")
    for va, row in windows.items():
        start, end = image.exact_fde(va)
        require(row["target"] == "node115" and row["end"] == end and
                row["target_body_sha256"] == sha(read(image, va, end-start)), "prior FDE")
    return {va: r["id"] for va, r in windows.items()}


def extract(image, folder, ids):
    files = {c: [Object(f) for f in sorted(folder.glob(f"sep.{c}-*.rcgu.o.rcgu.o"))]
             for c in ("ethers_core", "ethabi")}
    chosen = {}
    for va, (crate, frag, size, _, _) in BODIES.items():
        matches = [x for obj in files[crate] for x in obj.candidates(frag, size, va)]
        chosen[va], = matches
    records, source = [], b""
    external = model.glob_dat_names(image)
    helpers = set()
    for va, (obj, name) in chosen.items():
        start, end = image.exact_fde(va)
        body, target = obj.bytes(name), read(image, va, end-start)
        fields = list(obj.relocs(name))
        require((len(target), len(fields)) == BODIES[va][2:4], "target length and fields")
        for r in fields:
            off = r["offset"]
            dest = va + off + struct.unpack_from("<i", target, off)[0] - r["addend"]
            r["destination"] = dest
            require(r["value"] == 0, "section offset")
            if r["kind"] == 2:
                require(r["addend"] == (5 if va == ENTRY and off == 0x593 else -4), "data addend")
                r["data"] = data_reference(image, obj, r["section"], name, va, dest)
                continue
            require(r["kind"] in (4, 9) and r["addend"] == -4, "call form")
            callee = r["symbol"] or r["section"].removeprefix(".text.")
            if dest in external:
                require(r["kind"] == 9 and external[dest] == callee and callee in ("memcpy", "memmove"),
                        "external slot")
                continue
            if dest == 0x63f0a50:
                require(r["kind"] == 4 and callee == "_Unwind_Resume", "PLT symbol")
                r["slot"] = resume(image)
                continue
            bound = image.relative()[dest] if r["kind"] == 9 else dest
            r["callee"] = bound
            if bound in chosen:
                require(chosen[bound][1][6:] == callee, "internal symbol")
            else:
                require(HELPERS[bound] in callee, "prior helper")
                helpers.add(bound)
                r["prior_window"] = ids[bound]
        bind(body, target, va, fields)
        result = byte_progress.compare(body, target, fields)
        require(result["relocation_qualified"], "non-relocation mismatch")
        altered = bytearray(body)
        altered[0] ^= 1
        reject(bind, altered, target, va, fields)
        for r in fields:
            r["destination"] += 1
            reject(bind, body, target, va, fields)
            r["destination"] -= 1
        records.append(dict(start=start, end=end, target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(source), source_body_sha256=sha(body), dependency=BODIES[va][4],
                            symbol=name[6:], relocations=fields, comparison=result))
        source += body
    require(helpers == HELPERS.keys(), "helper coverage")
    pkgs = tomllib.loads(LOCK.read_text(encoding="utf-8"))["package"]
    versions = {p["name"]: [p["version"], p["checksum"]] for p in pkgs
                if p["name"] in ("ethers-core", "ethabi", "tikv-jemallocator", "tiny-keccak")}
    meta = dict(target_sha256=TARGET, lock_sha256=sha(LOCK.read_bytes()), packages=versions, records=records)
    return {"records.json": json.dumps(meta, indent=2)+"\n", "rebuilt.hex": source.hex()+"\n"}


def portable(data):
    # Rust's anonymous symbol identifiers vary with the absolute Cargo source directory.
    data = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", data)
    # The same private ThinLTO symbol has a different promotion ID when
    # built in another checkout. Preserve distinct ID groups and Rust hashes.
    ids = {}
    return re.sub(r'\.llvm\.([0-9]+)(?=")', lambda m: ".llvm." + str(
        ids.setdefault(m[1], len(ids))), data)


def main():
    im = model.load_image(expected=TARGET)
    ids = dependencies(im)
    one, two = [extract(im, BUILD/str(i), ids) for i in (1, 2)]
    require(one == two, "different ThinLTO builds")
    print("Node #115", TARGET)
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
              len(r["relocations"]), "fields")
    print("Two matching links, 17 prior callees, 18 jump destinations, four locations and two literals")
    print("Rejected six opcode mutations, 120 shifted destinations and 18 changed jump entries")


if __name__ == "__main__":
    main()
