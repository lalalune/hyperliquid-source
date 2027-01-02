"""Extract the post-ThinLTO save-height compiler graph without opening a target ELF."""
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as uc

HERE = Path(__file__).resolve().parent
# Identify monomorphizations independently of crate-number hashes.
FIND = {
    "height": ("11save_height5savep17", 834),
    "hashes": ("11save_height5savep17", 740),
    "json_error": ("11save_height5savep28", 197),
    "pack_error": ("11save_height5savep28", 185),
    "pack": ("save_height..LtHashes$", 372),
    "json": ("save_height..LtHashes$", 843),
    "io_drop": ("drop_in_place$LT$std..io..error..Error$", 173),
    "drop_pack": ("drop_in_place$LT$rmp_serde..encode..Error$", 70),
    "format": ("_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display", 19),
    "report": ("6anyhow9__private10format_err", 58),
}
LITERALS = {
    ("height", 251): b"rmp", ("hashes", 235): b"rmp", ("hashes", 416): b"  ",
    ("json_error", 51): b"\x06savep \xc0\x02: \xc0\0",
    ("pack_error", 47): b"\x06savep \xc0\x02: \xc0\0",
}
for role, offsets in [("json", (88, 192, 300)), ("pack", (127, 196, 256))]:
    for k, value in zip(offsets, (b"accounts_hash", b"contracts_hash", b"storage_hash")):
        LITERALS[role, k] = value


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def frame_digest(f):
    data = {k: f[k] for k in uc.FIELDS}
    return sha(json.dumps(data, default=bytes.hex, sort_keys=True).encode())


def collect(target):
    deps = target / "release/deps"
    stem, = {p.name.split(".")[0] for p in sorted(deps.glob("save_height-*.save_height.*-cgu.00.rcgu.o"))}
    found, out = {}, {}
    for path in sorted(deps.glob(stem + ".save_height.*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(data)
        for names, sec, off, size in obj.functions():
            for role, (prefix, width) in FIND.items():
                if prefix in names[0] and size == width:
                    check(role not in found, "ambiguous object " + role)
                    found[role] = obj, names[0], sec, off, size
    check(found.keys() == FIND.keys(), "incomplete compiler set")
    by_name = {entry[1]: role for role, entry in found.items()}
    # Keep exact symbol identity for repeated edges, including the local I/O drop.
    obj, _, sec, base, _ = found["pack_error"]
    check(by_name[obj.symbol(obj.relocations(sec)[base + 123][1])] == "io_drop", "drop owner")
    for role, (o, name, sec, start, n) in found.items():
        body, mask = o.body(sec, start, n)
        fields = []
        for k, width in mask:
            kind, index, addend = o.relocations(sec)[start + k]
            check(width == 4 and addend == -4 and body[k:k + 4] == bytes(4), "not RELA")
            sym = o.symbol(index)
            fields.append([k, kind, by_name.get(sym, "")])
            if (role, k) in LITERALS:
                expected = LITERALS[role, k]
                _, _, sh, pos, _ = o.syms[index]
                check(sh and o.section(sh)[pos:pos + len(expected)] == expected, "literal")
                fields[-1].append(expected.hex())
        core = dict(size=n, sha256=sha(body), fields=fields,
                    symbol=re.sub(r"17h[0-9a-f]{16}E$", "E", name),
                    unwind_sha256=frame_digest(o.frame(sec, start)))
        out[role] = core
    for a, k, b, z in [
        ("hashes", 235, "height", 251), ("hashes", 245, "height", 261),
        ("hashes", 499, "height", 498), ("hashes", 525, "height", 532),
        ("hashes", 603, "height", 743), ("hashes", 667, "height", 642),
        ("pack_error", 18, "json_error", 19), ("pack_error", 47, "json_error", 51),
        ("pack_error", 57, "json_error", 61), ("pack_error", 123, "json_error", 114),
        ("pack_error", 123, "drop_pack", 49),
    ]:
        first, _, sec, start, _ = found[a]
        second, _, sec2, pos, _ = found[b]
        i = first.relocations(sec)[start+k][1]
        j = second.relocations(sec2)[pos+z][1]
        check(first is second and i == j, "different symbol within object")
    return out


if __name__ == "__main__":
    result = collect(Path(sys.argv[1]))
    output = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    if sys.argv[2:] == ["--write"]:
        (HERE / "compiler.json").write_bytes(output)
    check(output == (HERE / "compiler.json").read_bytes(), "different compiler result")
    print("Compiler graph", len(result), sha(output))
