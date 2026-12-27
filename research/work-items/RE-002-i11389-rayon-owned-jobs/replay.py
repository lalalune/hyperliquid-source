"""Compare both complete StackJob frames for an owned capture, offline."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare, relaxation_bytes
from unwind_compare_115 import SHA256, load_target, require

COLD, CROSS = 0x565dd80, 0x56696e0
# size, raw equal, fixed, producer FDE, LEA, injection call
WINDOWS = {COLD: (667, 601, 588, 0x4f0d6b0, 0x4f0d735, 0x4f0d744),
           CROSS: (794, 720, 703, 0x59eae00, 0x59eae99, 0x59eaea6)}
# Compiler symbol role, RELA kind, base, site in each method.
RULES = (
    ("19WORKER_THREAD_STATE", 22, -0x488, 190, 188),
    ("2m05work0", 4, 0x5443930, 219, 217),
    ("release", 9, 0x64e5be0, 314, 306),
    ("_rjem_je_sdallocx", 9, 0x64df4a0, 395, 387),
    ("LatchRef", 4, 0x565be80, 424, None),
    ("20wake_specific_thread", 4, 0x5bc0de0, None, 483),
    ("9drop_slow", 9, 0x64e0be0, None, 510),
    (".rodata", 2, 0x928cb4, 449, 535),
    ("rel.ro", 2, 0x64a88b0, 456, None),
    ("rel.ro", 2, 0x64a88c8, None, 542),
    ("9panicking5panic", 9, 0x64df730, 467, 553),
    ("rel.ro", 2, 0x64ab630, 476, 565),
    ("13unwrap_failed", 9, 0x64df830, 482, 571),
    ("_rjem_je_sdallocx", 9, 0x64df4a0, 543, 635),
    ("9drop_slow", 9, 0x64e0be0, None, 685),
    ("16panic_in_cleanup", 9, 0x64df4c0, None, 693),
    ("AbortIfPanic", 9, 0x64e6fb8, 582, 709),
    ("16panic_in_cleanup", 9, 0x64df4c0, 590, 717),
    ("drop_in_place$LT$rayon_core..thread_pool", 4, 0x5639350, 603, 730),
    ("20___rust_panic_cleanup", 9, 0x64dfe88, 612, 739),
    ("18GLOBAL_PANIC_COUNT", 9, 0x64dfe90, 619, 746),
    ("17LOCAL_PANIC_COUNT", 23, -0x460, 632, 759),
    ("17LOCAL_PANIC_COUNT", 23, -0x460, 646, 773),
    ("16panic_in_cleanup", 9, 0x64df4c0, 663, 790),
)
GOT = {0x64e5be0: 0x5a8b8e0, 0x64df4a0: 0x635de30, 0x64e0be0: 0x5bc2520,
       0x64df730: 0x1680e60, 0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab,
       0x64e6fb8: 0x5bbf660, 0x64dfe88: 0x5bb19f0, 0x64dfe90: 0x6500090}


def digest(data):
    return sha256(data).hexdigest()


def rules(va):
    return [(r[3 if va == COLD else 4], *r[:3]) for r in RULES
            if r[3 if va == COLD else 4] is not None]


def references(image, va, data):
    size, _, _, owner, lea, call = WINDOWS[va]
    require(image.fdes[va]["end"] == va+size and
            image.fdes[owner]["end"] == owner+(543 if va == COLD else 413), "frame range")
    ptr = image.body(lea, 7)
    send = image.body(call, 5)
    require(ptr[:3] == bytes.fromhex("488d35") and
            lea+7+struct.unpack_from("<i", ptr, 3)[0] == va and send[0] == 0xe8 and
            call+5+struct.unpack_from("<i", send, 1)[0] == 0x5bbfe20, "job pointer")
    for addr, dest in GOT.items():
        require(image.slots[addr] == hex(dest), "GOT")
    for addr, length in ((0x5443930, 4992), (0x5639350, 192), (0x565be80, 305),
                         (0x5bc0de0, 377), (0x5a8b8e0, 100)):
        require(image.fdes[addr]["end"] == addr+length, "callee extent")
    require(image.body(0x5bbd780, 17) == bytes.fromhex("64488b042500000000488d8078fbffffc3"),
            "worker getter")
    require(image.body(0x565dc10+307, 18) == bytes.fromhex("6448ff0c25a0fbffff64c60425a8fbffff00"),
            "panic TLS")
    for p, tag, kind, addr in rules(va):
        if kind != 2:
            continue
        val = data[str(p)]
        if tag == ".rodata":
            at = image._offset(".rodata", addr)
            require(val.encode() == image.data[at:at+54], "worker assertion")
        else:
            at = image._offset(".data.rel.ro", addr)
            length, line, col = struct.unpack_from("<QII", image.data, at+8)
            file_at = image._offset(".rodata", int(image.slots[addr], 16))
            path = image.data[file_at:file_at+length].decode()
            require(path.endswith("/rayon-core/" + val["path"]) and
                    (line, col) == (val["line"], val["column"]), "panic location")


def place(va, raw, fields):
    require(len(raw) == WINDOWS[va][0] and len(fields) == len(rules(va)), "extent")
    linked = bytearray(raw)
    for r, (p, tag, kind, base) in zip(fields, rules(va)):
        add = (8 if p in (646, 773) else 0) if kind == 23 else -4
        require((r["offset"], r["kind"], r["width"], r["addend"]) == (p, kind, 4, add)
                and tag in r["symbol"] and raw[p:p+4] == bytes(4), "RELA")
        if kind == 22:
            require(r["relaxation"] == "gottpoff-ie-le" and raw[p-3:p] == b"\x48\x8b\x05", "worker load")
            linked[p-3:p] = b"\x48\xc7\xc0"
            struct.pack_into("<i", linked, p, base)
            require(relaxation_bytes(raw, linked, p, kind, r["relaxation"]) == set(range(p-3, p)),
                    "IE to LE")
        elif kind == 23:
            require(r["tls_offset"] == base, "panic TLS base")
            struct.pack_into("<i", linked, p, base+add)
        else:
            struct.pack_into("<i", linked, p, base+add-(va+p))
    return bytes(linked)


def inspect(image, va, raw, fields, data, frame):
    references(image, va, data)
    target_frame = image.frame(va)
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target_frame[key], key)
    size, n, fixed = WINDOWS[va][:3]
    body = image.body(va, size)
    stats = compare(raw, body, fields)
    require(stats["raw_equal_bytes"] == n and
            stats["equal_non_relocation_bytes"] == stats["non_relocation_bytes"] == fixed, "counts")
    linked = place(va, raw, fields)
    require(linked == body, "placement")
    return linked


def unpack(record):
    frame = record["frame"].copy()
    for k in ("cie", "cfa", "lsda"):
        frame[k] = bytes.fromhex(frame[k])
    frame["types"] = tuple(frame["types"])
    frame["sites"] = list(map(tuple, frame["sites"]))
    frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
    return bytes.fromhex(record["raw"]), record["fields"], record["data"], frame


def archived():
    doc = json.loads((HERE / "records.json").read_bytes())
    return {x["start"]: unpack(x) for x in doc["windows"]}, unpack(doc["control"])


def pack(raw, fields, data, frame):
    return dict(raw=raw.hex(), raw_sha256=digest(raw), fields=fields, data=data,
                frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})


def report(image, selected, control):
    linked = b""
    windows = []
    print("node #115", SHA256)
    for va in WINDOWS:
        raw, fields, data, frame = selected[va]
        body = inspect(image, va, raw, fields, data, frame)
        size, n, fixed = WINDOWS[va][:3]
        print(hex(va), hex(va+size), f"raw {n}/{size} fixed {fixed}/{fixed} placed {size}/{size}", digest(body))
        print("unwind", frame["sites"])
        print("data", data)
        for p, tag, kind, base in rules(va):
            print(p, kind, tag, hex(base), body[p:p+4].hex())
        windows.append(dict(start=va, end=va+size, offset=len(linked), placed_sha256=digest(body),
                            bindings=rules(va), **pack(raw, fields, data, frame)))
        linked += body
    diff = list(compare(control[0], image.body(CROSS, 794), control[1])["non_relocation_difference_offsets"])
    require(diff == [293, 303], "automatic row layout")
    print("automatic row layout fixed differences", diff)
    doc = dict(target_sha256=SHA256, windows=windows, slots=GOT, control=pack(*control),
               inputs={f: digest((HERE / f).read_bytes()) for f in ("job.rs", "Cargo.toml", "Cargo.lock")})
    return linked, (json.dumps(doc, indent=2)+"\n").encode()


def choose(result):
    for cross in (False, True):
        require(result[0, cross][0] == result[1, cross][0], "capture partition")
    return {COLD: result[0, False], CROSS: result[0, True]}, result[8, True]


if __name__ == "__main__":
    if "--rebuild" in sys.argv:
        from rebuild import build
        first = build()
        require(first == build(), "two clean builds")
        args = choose(first)
    else:
        require("--write" not in sys.argv, "regeneration requires --rebuild")
        args = archived()
    linked, doc = report(load_target(), *args)
    for name, blob in (("placed.bin", linked), ("records.json", doc)):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)
