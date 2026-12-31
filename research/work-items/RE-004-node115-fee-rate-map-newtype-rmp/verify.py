"""RE-004: node #115 rmp_serde serialize_newtype_struct::<[f64; 4]> for FeeRateMapSerde (two windows).

The fee-rate map is written as the newtype FeeRateMapSerde([f64; 4]) (a MessagePack array of four
f64). The base is the trading-state harness of RE-002-node115-trading-state-encoders. The patch changes one line
of its l/src/exch.rs: FeeRateMap serializes through FeeRateMapSerde instead of a derived struct.

Default mode replays rebuilt.bin/records.json against the pinned #115 image (no build).
--build copies the base harness into two fresh temporary trees, applies the patch, builds the binary
target with 16 codegen units (cargo --offline --locked, ThinLTO, -C save-temps), requires both builds to
reproduce rebuilt.bin and the relocation lists, and runs the negative control (the unpatched harness).
--write regenerates rebuilt.bin/records.json from a fresh build. No target execution.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC32, PLT32 = 2, 4
BASE = "research/work-items/RE-002-node115-trading-state-encoders"
LINKED = ("research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors", "research/work-items/RE-012-node115-tuple-line-writers")
EXCH = "l/src/exch.rs"
OLD = "#[derive(Ser, PartialEq)]  pub struct FeeRateMap { a: f64, b: f64, c: f64, d: f64 }"
NEW = ("#[derive(PartialEq)]  pub struct FeeRateMap { a: f64, b: f64, c: f64, d: f64 }\n"
       "impl serde::Serialize for FeeRateMap { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> "
       "{ FeeRateMapSerde([self.a, self.b, self.c, self.d]).serialize(s) } }")
UNITS = [
    dict(id="node115-fees-rate-map-newtype-rmp-226b810", start=0x226B810, length=384,
         calls={"write_array_len": 0x25E7940, "write_f64": 0x25E85A0, "3end": 0x22997F0}),
    dict(id="node115-fees-rate-map-newtype-rmp-owned-2276490", start=0x2276490, length=772,
         calls={"write_f64": 0x25E84F0, "3end": 0x22999E0, "do_reserve_and_handle": 0x231E050}),
]
ERROR_TEXT = b"expected i8 and bytes"


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(blob):
    return sha256(blob).hexdigest()


def tree(tmp, patched):
    """Copy the base harness to tmp/research/work-items/<name>/harness at the depth its relative paths expect."""
    (tmp / "research/work-items").mkdir(parents=True)
    os.symlink(ROOT / "src", tmp / "src")
    for p in LINKED:
        os.symlink(ROOT / p, tmp / p)
    h = tmp / "research/work-items/harness-copy/harness"
    shutil.copytree(ROOT / BASE / "harness", h)
    if patched:
        f = h / EXCH
        text = f.read_text()
        require(text.count(OLD) == 1, "patch anchor in " + EXCH)
        f.write_text(text.replace(OLD, NEW))
    return h


def build(tmp, patched):
    h = tree(tmp / "src", patched)
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(tmp / "t"),
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target",
                    "x86_64-unknown-linux-gnu", "--manifest-path", str(h / "Cargo.toml"), "-p", "trading_state_encoders",
                    "--bin", "trading_state_encoders_one"], env=env, check=True, capture_output=True)
    objs = sorted((tmp / "t/x86_64-unknown-linux-gnu/release/deps").glob("trading_state_encoders_one-*.rcgu.o"))
    objs = [o for o in objs if o.read_bytes()[:4] == b"\x7fELF"]
    require(bool(objs), "no codegen objects")
    return objs


def parse(obj):
    secs = sections(obj)
    data = [obj[s["offset"]:s["offset"] + s["size"]] if s["type"] != 8 else b"" for s in secs]
    byname = dict((s["name"], i) for i, s in enumerate(secs))
    strtab = data[byname[".strtab"]]
    syms = []
    for n, info, _o, idx, value, size in struct.iter_unpack("<IBBHQQ", data[byname[".symtab"]]):
        syms.append((strtab[n:strtab.index(0, n)].decode(), info & 15, idx, value, size))
    return secs, data, byname, syms


def newtype_writers(objs):
    """Every serialize_newtype_struct function of the objects that calls write_f64 and SerializeTuple::end."""
    out = []
    for o in objs:
        secs, data, byname, syms = parse(o.read_bytes())
        for name, kind, idx, value, size in syms:
            if kind != 2 or "24serialize_newtype_struct" not in name or not 0 < idx < len(secs):
                continue
            rela = byname.get(".rela" + secs[idx]["name"])
            relocs = []
            for off, info, addend in struct.iter_unpack("<QQq", data[rela]) if rela is not None else ():
                if value <= off < value + size:
                    sname, _k, sidx, svalue, _s = syms[info >> 32]
                    blob = data[sidx][svalue + addend + 4:][:len(ERROR_TEXT)] if 0 < sidx < len(secs) else b""
                    relocs.append(dict(offset=off - value, kind=info & 0xffffffff, addend=addend, symbol=sname, data=blob))
            names = " ".join(r["symbol"] for r in relocs)
            if "write_f64" in names and "SerializeTuple" in names:
                out.append(dict(symbol=name, body=data[idx][value:value + size], relocations=relocs))
    return out


def pick(found, unit):
    bodies = dict()
    for f in found:
        if len(f["body"]) == unit["length"]:
            bodies.setdefault(f["body"], f)
    require(len(bodies) == 1, "expected one distinct " + str(unit["length"]) + " B body, got " + str(len(bodies)))
    return list(bodies.values())[0]


def fields_of(unit, relocs):
    rows = []
    for r in relocs:
        row = dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
        if r["kind"] == PLT32:
            hit = [k for k in unit["calls"] if k in r["symbol"]]
            require(len(hit) == 1, "no unique call label for " + r["symbol"][-60:])
            row["label"] = hit[0]
        else:
            require(r["kind"] == PC32 and r["data"] == ERROR_TEXT, "unexpected relocation " + r["symbol"][-50:])
            row["label"] = "data"
            row["data_hex"] = r["data"].hex()
        rows.append(row)
    return rows


def reader(image):
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s["type"] != 8 and s["address"] <= va and va + length <= s["address"] + s["size"]]
        o = s["offset"] + va - s["address"]
        return image[o:o + length]
    return read


def validate(read, starts, unit, target, body, fields):
    result = compare(body, target, [dict(offset=f["offset"], width=4, kind=f["kind"], addend=f["addend"],
                                         label=f["label"]) for f in fields])
    require(result["relocation_qualified"], "non-relocation difference at " + hex(unit["start"]))
    bound = []
    for f in fields:
        va = unit["start"] + f["offset"] + struct.unpack_from("<i", target, f["offset"])[0] - f["addend"]
        if f["kind"] == PLT32:
            require(va in starts and va == unit["calls"][f["label"]], "call destination " + f["label"])
        else:
            want = bytes.fromhex(f["data_hex"])
            require(read(va, len(want)) == want, "data destination at +" + hex(f["offset"]))
        bound.append(dict(f, symbol_va=va))
    return result, bound


def check(read, starts, unit, body, fields):
    target = read(unit["start"], unit["length"])
    result, bound = validate(read, starts, unit, target, body, fields)
    for i in range(unit["length"]):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(read, starts, unit, bytes(changed), body, fields)
        except (ValueError, KeyError):
            continue
        raise ValueError("undetected change at +" + str(i) + " in " + hex(unit["start"]))
    return target, result, bound


def build_records():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        a = newtype_writers(build(tmp / "a", True))
        b = newtype_writers(build(tmp / "b", True))
        built = []
        for unit in UNITS:
            f, g = pick(a, unit), pick(b, unit)
            require(f["body"] == g["body"], "two builds differ at " + hex(unit["start"]))
            built.append(f)
        n = newtype_writers(build(tmp / "n", False))
        return built, sorted(set(len(x["body"]) for x in n)), set(x["body"] for x in n)


def main():
    mode = sys.argv[1:]
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "expected pinned #115")
    read = reader(image)
    _, frames, _ = fde_extents(image)
    starts = set(x["start"] for x in frames)
    for unit in UNITS:
        frame, = [x for x in frames if x["start"] == unit["start"]]
        require(frame["end"] - frame["start"] == unit["length"] and frame["section"] == ".text", "FDE extent")
    base_sha = sha((ROOT / BASE / "harness" / EXCH).read_bytes())
    if mode in (["--build"], ["--write"]):
        built, neg_sizes, neg_bodies = build_records()
        bodies = [f["body"] for f in built]
        fieldss = [fields_of(u, f["relocations"]) for u, f in zip(UNITS, built)]
        for f in built:
            print("built", f["symbol"][-60:], len(f["body"]), "bytes")
        print("negative control (unpatched harness): newtype writers calling write_f64 and Tuple end, sizes", neg_sizes)
        require(not any(x in neg_bodies for x in bodies), "negative control reproduces a rebuilt body")
        if mode == ["--build"]:
            require(b"".join(bodies) == (HERE / "rebuilt.bin").read_bytes(), "rebuilt.bin drift")
        negative = dict(change="base harness without the patch (FeeRateMap derived as a struct)", sizes=neg_sizes)
    else:
        blob = (HERE / "rebuilt.bin").read_bytes()
        old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
        require(old["base_exch_rs_sha256"] == base_sha, "base harness exch.rs changed since the record")
        bodies, at = [], 0
        for unit in UNITS:
            bodies.append(blob[at:at + unit["length"]])
            at += unit["length"]
        keep = ("offset", "width", "kind", "addend", "label", "data_hex")
        fieldss = [[dict((k, r[k]) for k in keep if k in r) for r in rec["relocations"]] for rec in old["records"]]
        negative = old["negative_control"]
    records, offset = [], 0
    for unit, body, fields in zip(UNITS, bodies, fieldss):
        require(len(body) == unit["length"], "body length")
        target, result, bound = check(read, starts, unit, body, fields)
        print(unit["id"], hex(unit["start"]), dict((k, result[k]) for k in ("bytes", "raw_equal_bytes", "relocation_qualified")),
              len(bound), "relocations bound,", unit["length"], "one-bit corruptions rejected")
        records.append(dict(id=unit["id"], start=unit["start"], end=unit["start"] + unit["length"], source_offset=offset,
                            target_body_sha256=sha(target), source_body_sha256=sha(body), relocations=bound, comparison=result))
        offset += unit["length"]
    report = dict(target_sha256=SHA, base_harness=BASE + "/harness", base_exch_rs_sha256=base_sha,
                  patch=dict(file=EXCH, old=OLD, new=NEW),
                  toolchain="rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, 16 codegen units, bin trading_state_encoders_one, -C save-temps",
                  crates="serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 (base harness Cargo.lock)",
                  rebuilt_bin="rebuilt.bin holds the bodies concatenated in record order (source_offset)",
                  negative_control=negative, records=records)
    out = json.dumps(report, indent=2) + "\n"
    if mode == ["--write"]:
        (HERE / "rebuilt.bin").write_bytes(b"".join(bodies))
        (HERE / "records.json").write_text(out)
    require((HERE / "records.json").read_text() == out, "records.json drift")
    require((HERE / "rebuilt.bin").read_bytes() == b"".join(bodies), "rebuilt.bin drift")
    print("RE-004 #115", SHA, len(UNITS), "windows,", sum(u["length"] for u in UNITS), "bytes relocation-qualified")


if __name__ == "__main__":
    main()
