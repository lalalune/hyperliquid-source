"""Predict two #3924 dispatch copies using the existing timed copy and sibling callers."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

SOURCE = ROOT / "research/work-items/RE-010-i3924-ad23-subaccount"
PROFILES = {"central": (0x285c7e0, 2491, 27), "timed": (0x5342e30, 2246, 23),
            "recording": (0x5343700, 2621, 25)}
# Displacement position, not instruction start. Each site is outside all three handlers.
CENTRAL = {
    "volumes": [(0x2c59480, 332), (0x2c59480, 411)],
    "location": [(0x2c59480, 445)],
    "overflow": [(0x2c59480, 451), (0x55cfa30, 599)],
    "hash": [(0x2c69220, 0x24c), (0x2bed270, 0x5c4), (0x22e6390, 64)],
    "find_user": [(0x2c69220, 0x2a0)],
    "profile": [(0x2c69220, 0x390)],
    "find_policy": [(0x2bed270, 0x618)],
    "settings": [(0x2bed270, 0x68e)],
    "holding_key_h": [(0x22e6390, 105), (0x22e6390, 414)],
    "holdings": [(0x22e6390, 113), (0x22e6390, 0x27d)],
}
RECORDING = {
    "sum": [(0x55cfa30, 366)],
    "now": [(0x51fb310, 160), (0x51fbe10, 52)],
    "record": [(0x51fb310, 351), (0x51fbe10, 309)],
}


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return sha256(b).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def role(name):
    prefix = "_ZN10subaccount"
    if name.startswith(prefix):
        stem = name[len(prefix):].split("17h")[0]
        plain = stem.lstrip("0123456789")
        check(stem == str(len(plain)) + plain, "Rust name")
        return plain
    if name.startswith("rel.ro..Lanon."):
        return "location"
    if name.startswith("_R") and "5alloc7raw_vec12handle_error" in name:
        return "handle_error"
    return name


def compile_copy(mode):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                        "-Dwarnings", "--crate-name", "subaccount", "--emit=obj", "-Copt-level=3",
                        "-Coverflow-checks=yes", "--cfg", mode, "--crate-type=bin", "-Ccodegen-units=16",
                        "-Clto=thin", "-Csave-temps", "--out-dir", temp,
                        str(SOURCE.relative_to(ROOT) / "create.rs")], cwd=ROOT, check=True)
        found = []
        for path in Path(temp).glob("subaccount*.o"):
            obj = uc.Object(path.read_bytes())
            for names, sec, pos, n in obj.functions():
                if "create" not in names:
                    continue
                raw = obj.section(sec)
                check(pos == 0 and len(raw) == n, "STT_FUNC")
                fields = [(off, kind, add, obj.symbol(sym))
                          for off, (kind, sym, add) in sorted(obj.relocations(sec).items())]
                found.append((raw, fields))
        result, = found
        return result


def inputs(rebuild=False):
    if rebuild:
        (ROOT / "work").mkdir(exist_ok=True)
    data = bytes.fromhex((SOURCE / "rebuilt.hex").read_text())
    result, pos = {}, 0
    # Use only compiler identities and records. Exclude the recorded placement and target fields.
    for row, (mode, (_, n, count)) in zip(read(SOURCE / "records.json")["records"], PROFILES.items(), strict=True):
        body = data[pos:pos+n]
        check(row["copy"] == mode and row["source_offset"] == pos and row["source_length"] == n
              and digest(body) == row["source_body_sha256"], "source record")
        fields = [(f["offset"], f["kind"], f["addend"], f["symbol"]) for f in row["relocations"]]
        check(len(fields) == count, "field count")
        if rebuild:
            fresh = compile_copy(mode)
            check(fresh == (body, fields), "rebuild: " + mode)
            body, fields = fresh
        result[mode] = body, [(p, k, a, role(s)) for p, k, a, s in fields]
        pos += n
    check(pos == len(data), "body pack")
    return result


def operand(image, start, pos, kind):
    check(pos >= 3 and start+pos+4 <= image.fdes[start]["end"], "witness extent")
    raw = image.body(start+pos-3, 7)
    check((kind == 4 and raw[2] == 0xe8) or (kind == 9 and (raw[1:3] == b"\xff\x15" or raw[:3] == b"\x48\x8b\x05"))
          or (kind == 2 and raw[1] == 0x8d and raw[2] & 0xc7 == 5), f"witness opcode {start:#x} {pos} {raw.hex()}")
    return start + pos + 4 + struct.unpack_from("<i", raw, 3)[0]


def timed(image, models):
    start, size, _ = PROFILES["timed"]
    shard = ROOT / "research/byte-windows/fp-action-dispatch.json"
    row, = [w for w in read(shard)["windows"] if w["start"] == start]
    check(image.fdes[start]["end"] == row["end"] == start+size and digest(image.body(start, size))
          == row["source"]["body_sha256"] == row["target_body_sha256"], "timed window")
    table = {}
    for pos, kind, add, name in models["timed"][1]:
        check(add == -4 and models["timed"][0][pos:pos+4] == bytes(4), "timed field")
        dest = operand(image, start, pos, kind)
        check(table.setdefault((kind, name), dest) == dest, "timed alias")
    return table


def link(image, mode, model, peer, overrides):
    start = PROFILES[mode][0]
    raw, fields = model
    data, end, decisions = bytearray(raw), 0, []
    for pos, kind, add, name in fields:
        check(pos >= end and add == -4 and raw[pos:pos+4] == bytes(4), "compiler field")
        if name in overrides:
            sites = overrides[name]
            values = {operand(image, address, offset, kind) for address, offset in sites}
            check(len(values) == 1, "inconsistent witnesses")
            dest, = values
            check(kind != 4 or dest in image.fdes, "callee")
            if kind == 9:
                image._offset(".got", dest)
                check(int(image.slots[dest], 16) in image.fdes, "relative slot")
            if kind == 2:
                location = image._offset(".data.rel.ro", dest)
                length, line, col = struct.unpack_from("<QII", image.data, location+8)
                ptr = image._offset(".rodata", int(image.slots[dest], 16))
                check((line, col) == (682, 1) and image.data[ptr:ptr+length].endswith(b"l1/src/qtys/impl_ntl.rs"),
                      "location")
            basis = "sibling"
        else:
            dest = peer[kind, name]
            basis = "timed"
        struct.pack_into("<i", data, pos, dest+add-start-pos)
        decisions.append(dict(offset=pos, role=name, kind=kind, address=hex(dest), basis=basis))
        end = pos+4
    check(set(overrides) <= {r[3] for r in fields}, "unused override")
    return bytes(data), decisions


def predict(image, models):
    peer = timed(image, models)
    output, log = bytearray(), []
    for mode, overrides in (("central", CENTRAL), ("recording", RECORDING)):
        start, size, _ = PROFILES[mode]
        raw, _ = models[mode]
        linked, decisions = link(image, mode, models[mode], peer, overrides)
        log.append(dict(profile=mode, start=start, size=size, offset=len(output), source_sha256=digest(raw),
                        linked_sha256=digest(linked), gain=sum(x != y for x, y in zip(raw, linked)),
                        counts=Counter(x["basis"] for x in decisions), fields=decisions))
        output.extend(linked)
    return bytes(output), log


def calculate(image, rebuild=False):
    data, records = predict(image, inputs(rebuild))
    for row in records:
        start, size, offset = row["start"], row["size"], row["offset"]
        check(image.fdes[start]["end"] == start+size, "FDE")
        check(image.body(start, size) == data[offset:offset+size], "placed body")
    check(sum(r["gain"] for r in records) == 198, "gain")
    return data, dict(target_sha256=uc.SHA256, records=records)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    linked, report = calculate(uc.load_target(), ap.parse_args().rebuild)
    check(linked == (HERE / "linked.bin").read_bytes() and report == read(HERE / "records.json"), "replay")
    print("Subaccount dispatch: 4914 -> 5112 bytes, 52 fields")
