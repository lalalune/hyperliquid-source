"""RE-011 #3922. Follow the actual compiler references out of JsonStorageKey."""
import argparse
import json
import struct
import subprocess
from pathlib import Path

from verify import HERE, digest, direct, readers, require, unwind
import byte_progress
import vaults_registry_i3925 as registry

KEY = 0x2666d20
IO, CONTENT, CUSTOM = 0x26ae520, 0x26b1b00, 0x2e322d0
FREE = 0x635de30
EXPECTED = {
    14: 0x1d6ca70, 92: 0x21cf920, 138: FREE, 189: IO, 205: FREE,
    218: 0x21cfe10, 264: FREE, 303: IO, 319: FREE, 326: 0x5f3d0b,
    336: CUSTOM, 353: CONTENT, 385: FREE, 400: CONTENT,
    408: 0x63f0a50, 414: 0x1680cab,
}
LABEL = b"data did not match any variant of untagged enum JsonStorageKey"
BIN, RECORD = HERE / "key.bin", HERE / "key.json"


def name(symbol):
    return subprocess.check_output(["c++filt", "-i", "-s", "rust", symbol], text=True).strip()


def resolve(image, code, offset, kind):
    at = KEY + offset + 4 + struct.unpack_from("<i", code, offset)[0]
    return at, image.relative.get(at) if kind == 9 else at


def measure(func, a, image, target):
    obj, names, sec, pos, size = func
    body, mask = obj.body(sec, pos, size)
    code = image.read(a, image.fdes[a]-a, ".text")
    want, have = target.frame(a), obj.frame(sec, pos)
    require(size == len(code) == want["range"], "extent")
    require(not unwind.differences(have, want) and have["sites"] == want["sites"]
            and have["filters"] == want["filters"], f"{a:#x} frame mismatch")
    require(unwind.differences(dict(have, range=size-1), want) == ["range"], "short FDE")
    fields = []
    for offset, width in mask:
        kind, index, addend = obj.relocations(sec)[pos+offset]
        require(width == 4 and (a != KEY or addend == -4) and kind in (2, 4, 9), f"RELA {a:#x} {kind} {addend}")
        fields.append(dict(offset=offset, kind=kind, addend=addend))
    stats = byte_progress.compare(body, code, fields)
    require(stats["relocation_qualified"], f"{a:#x} {stats['non_relocation_difference_offsets'][:8]}")
    require(not byte_progress.compare(body, bytes([code[0]^1])+code[1:], fields)["relocation_qualified"], "opcode")
    row = dict(start=a, end=a+size, source_offset=0, symbol=name(names[0]),
               source_body_sha256=digest(body), target_body_sha256=digest(code),
               fde=want["fde"], cie=want["cie_va"], lsda=want["lsda_va"],
               sites=want["sites"], filters=want["filters"], relocations=fields, **stats)
    if a == CONTENT:
        # Some CGUs keep PLT32 relocations even for the two recursive calls.
        for off in (189, 203):
            require(code[off-1] == 0xe8 and off+4+struct.unpack_from("<i", code, off)[0] == 0,
                    "target recursion")
            rel = obj.relocations(sec).get(pos+off)
            if rel:
                kind, sym, addend = rel
                require((kind, addend) == (4, -4) and obj.syms[sym][2:4] == (sec, pos), "self RELA")
            else:
                require(off+4+struct.unpack_from("<i", body, off)[0] == 0, "local recursion")
    return row, body, code


def extract(folder, image, target):
    # Resolve local section symbols in the caller's own object. For externs
    # use the full v0 symbol, never a search for equal-length functions.
    objects = [unwind.Object(p.read_bytes()) for p in sorted((folder / "objects").glob("*.o"))
               if "deps_alloy_serde" in p.name]
    functions = [(o, *f) for o in objects for f in o.functions()]
    root, = [f for f in functions if any("JsonStorageKey" in s and "StrRead" in s
                                        and "11deserialize" in s for s in f[1])]
    obj, _, sec, pos, _ = root
    row, body, code = measure(root, KEY, image, target)
    require(len(code) == 418 and len(row["sites"]) == 9, "key range or LSDA")
    require([r["offset"] for r in row["relocations"]] == list(EXPECTED), "fields")
    children = {}
    for r in row["relocations"]:
        off, kind = r["offset"], r["kind"]
        ref = obj.relocations(sec)[pos+off][1]
        text, _, section, value, _ = obj.syms[ref]
        symbol = obj.text(text)
        at, dest = resolve(image, code, off, kind)
        require(dest == EXPECTED[off], f"destination +{off}")
        r.update(reference=at, destination=dest)
        if kind == 2:
            require(off == 326 and obj.section(section)[value:value+len(LABEL)] == LABEL
                    == image.read(at, len(LABEL), ".rodata"), "error text")
            r["literal"] = LABEL.decode()
        elif kind == 9:
            r["symbol"] = name(symbol)
            require((dest == FREE and symbol == "_rjem_je_sdallocx" and at == 0x64df4a0)
                    or (dest == 0x1680cab and r["symbol"].endswith("::panic_in_cleanup")
                        and at == 0x64df4c0), "GOT binding")
        elif dest == 0x63f0a50:
            require(symbol == "_Unwind_Resume", "resume import")
            r["symbol"] = symbol
        else:
            if section:
                child, = [f for f in functions if f[0] is obj and (f[2], f[3]) == (section, value)]
            else:
                child, = [f for f in functions if symbol in f[1]]
            require(children.setdefault(dest, child) == child, "inconsistent child")
            r["symbol"] = name(child[1][0])
        bad = bytearray(code)
        wrong = 0x21cfe10 if off == 92 else at + 4
        struct.pack_into("<i", bad, off, wrong - KEY - off - 4)
        require(byte_progress.compare(body, bad, row["relocations"])["relocation_qualified"]
                and resolve(image, bad, off, kind)[1] != dest, "wrong destination")
    require(not byte_progress.compare(body, code, row["relocations"][1:])["relocation_qualified"], "missing RELA")
    require(set(children) == {IO, CONTENT, CUSTOM, 0x1d6ca70, 0x21cf920, 0x21cfe10}, "children")
    helpers = [measure(c, a, image, target)[0] for a, c in sorted(children.items())]
    content, = [h for h in helpers if h["start"] == CONTENT]
    print("Content drop", content["source_body_sha256"], content["raw_equal_bytes"],
          [f["offset"] for f in content["relocations"]], "self +189 +203")
    # Keep both raw observations in the log. No new registration for this helper.
    return dict(target_sha256=readers.SHA, records=[row],
                children=[h for h in helpers if h["start"] != CONTENT],
                callers=direct(image, 0x1f4f020, KEY, 2)), body


def register(row):
    key = "node115-evm-rpc-json-storage-key-2666d20"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and KEY < w["end"]:
            require(w["id"] == key and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, RECORD)]
    window = dict(id=key, label="JsonStorageKey untagged decoder for eth_getStorageAt (0x2666d20)",
                  component="evm-rpc", dependency="vendored-crates", target="node115",
                  start=KEY, end=row["end"], target_body_sha256=row["target_body_sha256"],
                  source=dict(path=source, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
                  source_kind="Rust reconstruction with locked serde and Alloy, unplaced ThinLTO object",
                  boundary_basis="Complete node #115 FDE, LSDA and caller checks in key.py",
                  evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([window], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), "distinct builds")
    image, target = readers.Image(), unwind.load_target()
    proof, body = extract(args.first, image, target)
    require((proof, body) == extract(args.second, image, target), "build drift")
    data = (json.dumps(proof, indent=2, sort_keys=True) + "\n").encode()
    if args.write:
        RECORD.write_bytes(data)
        BIN.write_bytes(body)
    require(RECORD.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print(readers.SHA, "calls", *map(hex, proof["callers"]))
    for r in proof["records"] + proof["children"]:
        print(hex(r["start"]), r["bytes"], r["raw_equal_bytes"], len(r["relocations"]),
              len(r["sites"] or []), r["source_body_sha256"], r["symbol"])
    print("two key builds equal, 16 changed destinations rejected, opcode, omitted field and short frame rejected")
    if args.register:
        register(proof["records"][0])
