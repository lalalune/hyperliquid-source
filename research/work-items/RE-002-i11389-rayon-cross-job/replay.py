"""Verify a complete cross-registry Rayon job, including TLS and unwind rows."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare, relaxation_bytes
from unwind_compare_115 import SHA256, load_target, require

VA, END = 0x565c3f0, 0x565c5ce
# RELA offsets, kinds, compiler symbol tags, linked symbol or GOT slot.
BINDINGS = (
    (41, 22, "19WORKER_THREAD_STATE", -0x488),
    (121, 4, "10par_extend", 0x3d9ce60),
    (146, 4, "job..JobResult", 0x5620c90),
    (225, 4, "20wake_specific_thread", 0x5bc0de0),
    (252, 9, "9drop_slow", 0x64e0be0),
    (270, 2, ".rodata", 0x928cb4),
    (277, 2, "rel.ro", 0x64a88c8),
    (288, 9, "9panicking5panic", 0x64df730),
    (297, 2, "rel.ro", 0x64ab630),
    (303, 9, "13unwrap_failed", 0x64df830),
    (332, 9, "9drop_slow", 0x64e0be0),
    (340, 9, "16panic_in_cleanup", 0x64df4c0),
    (353, 4, "drop_in_place$LT$alloc..vec..Vec$LT$alloc..vec..Vec", 0x452db50),
    (364, 9, "16panic_in_cleanup", 0x64df4c0),
    (393, 9, "AbortIfPanic", 0x64e6fb8),
    (401, 9, "16panic_in_cleanup", 0x64df4c0),
    (410, 9, "20___rust_panic_cleanup", 0x64dfe88),
    (417, 9, "18GLOBAL_PANIC_COUNT", 0x64dfe90),
    (430, 23, "17LOCAL_PANIC_COUNT", -0x460),
    (438, 23, "17LOCAL_PANIC_COUNT", -0x460),
)
GOT = {0x64e0be0: 0x5bc2520, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10,
       0x64df4c0: 0x1680cab, 0x64e6fb8: 0x5bbf660, 0x64dfe88: 0x5bb19f0,
       0x64dfe90: 0x6500090}


def digest(data):
    return sha256(data).hexdigest()


def references(image, data):
    require(image.fdes[VA]["end"] == END, "job extent")
    for addr, dest in GOT.items():
        require(image.slots[addr] == hex(dest), "GOT binding")
    for addr, size in ((0x3d9ce60, 12), (0x5620c90, 332), (0x5bc0de0, 377), (0x452db50, 192)):
        require(image.fdes[addr]["end"] == addr+size, "callee extent")
    # The caller writes two captures at stack +40/+48 and passes the job at +8.
    require(image.fdes[0x59e9610]["end"] == 0x59e9610+419, "caller extent")
    require(image.body(0x59e9652, 15) == bytes.fromhex("c64424500148894c24284c89442430"), "captures")
    code = image.body(0x59e9670, 20)
    require(code[:3] == bytes.fromhex("488d35") and code[7:16] == bytes.fromhex("488d5424084c89e7e8")
            and 0x59e9677 + struct.unpack_from("<i", code, 3)[0] == VA
            and 0x59e9684 + struct.unpack_from("<i", code, 16)[0] == 0x5bbfe20, "job reference")
    require(image.body(0x5bbd780, 17) == bytes.fromhex("64488b042500000000488d8078fbffffc3"),
            "worker-thread TLS getter")
    require(image.body(0x565dc10+307, 18) == bytes.fromhex("6448ff0c25a0fbffff64c60425a8fbffff00"),
            "local panic-count pair")
    at = image._offset(".rodata", 0x928cb4)
    require(data["270"].encode() == image.data[at:at+54], "worker assertion")
    for key, addr in (("277", 0x64a88c8), ("297", 0x64ab630)):
        at = image._offset(".data.rel.ro", addr)
        length, line, col = struct.unpack_from("<QII", image.data, at+8)
        file_at = image._offset(".rodata", int(image.slots[addr], 16))
        path = image.data[file_at:file_at+length].decode()
        require(path.endswith("/rayon-core/" + data[key]["path"]) and
                (line, col) == (data[key]["line"], data[key]["column"]), "panic location")


def check_frame(frame, target):
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)
    require(len(frame["sites"]) == 9 and frame["sites"][2] == (224, 5, 309, 0), "wake unwind")


def place(raw, fields):
    require(len(raw) == END-VA and len(fields) == len(BINDINGS), "extent")
    linked = bytearray(raw)
    for r, (p, kind, label, dest) in zip(fields, BINDINGS):
        add = (8 if p == 438 else 0) if kind == 23 else -4
        require((r["offset"], r["width"], r["kind"], r["addend"]) == (p, 4, kind, add)
                and label in r["symbol"] and raw[p:p+4] == bytes(4), "relocation")
        if kind == 22:
            require(r["relaxation"] == "gottpoff-ie-le" and raw[p-3:p] == b"\x48\x8b\x0d", "worker load")
            linked[p-3:p] = b"\x48\xc7\xc1"
            struct.pack_into("<i", linked, p, dest)
            require(relaxation_bytes(raw, linked, p, kind, r["relaxation"]) == set(range(p-3, p)),
                    "TLS relaxation")
        elif kind == 23:
            require(r["tls_offset"] == dest, "panic offset")
            struct.pack_into("<i", linked, p, dest+add)
        else:
            struct.pack_into("<i", linked, p, dest+add-(VA+p))
    return bytes(linked)


def inspect(image, raw, fields, data, frame):
    references(image, data)
    check_frame(frame, image.frame(VA))
    target = image.body(VA, END-VA)
    result = compare(raw, target, fields)
    require(result["raw_equal_bytes"] == 409 and result["equal_non_relocation_bytes"] ==
            result["non_relocation_bytes"] == 395, "counts")
    linked = place(raw, fields)
    require(linked == target, "complete placement")
    return linked


def generate(image, positive, control_size):
    raw, fields, data, frame = positive
    linked = inspect(image, raw, fields, data, frame)
    require(control_size == 481, "borrowed closure control")
    doc = dict(target_sha256=SHA256, start=VA, end=END, source_sha256=digest((HERE / "job.rs").read_bytes()),
               raw=raw.hex(), raw_sha256=digest(raw), placed_sha256=digest(linked), fields=fields,
               bindings=BINDINGS, data=data, borrowed_size=control_size,
               frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})
    print("node #115", SHA256, hex(VA), hex(END))
    print("StackJob::execute raw 409/478 fixed 395/395 placed 478/478", digest(linked))
    print("CIE, CFA, personality and LSDA agree", frame["sites"])
    print("job pointer 0x59e9670, cross-registry source sites", data)
    for p, k, label, base in BINDINGS:
        print(p, k, label, hex(base), linked[p:p+4].hex())
    print("borrowed capture control", control_size)
    for name, blob in (("placed.bin", linked), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)


def archived():
    rec = json.loads((HERE / "records.json").read_bytes())
    frame = rec["frame"]
    for key in ("cie", "cfa", "lsda"):
        frame[key] = bytes.fromhex(frame[key])
    frame["types"] = tuple(frame["types"])
    frame["sites"] = list(map(tuple, frame["sites"]))
    frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
    return bytes.fromhex(rec["raw"]), rec["fields"], rec["data"], frame


if __name__ == "__main__":
    image = load_target()
    if "--rebuild" in sys.argv:
        from rebuild import build
        result = build()
        require(result == build(), "two clean builds")
        generate(image, result, len(build(borrowed=True)[0]))
    else:
        require("--write" not in sys.argv, "regeneration requires --rebuild")
        generate(image, archived(), 481)
