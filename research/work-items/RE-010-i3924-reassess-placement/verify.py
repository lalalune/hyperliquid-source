"""RE-010 #3924. Static central driver prediction using other layouts and callers."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

SOURCE = ROOT / "research/work-items/RE-010-i3924-ad23-reassess"
START, END = 0x2bed270, 0x2bedca2
PEERS = (0x54c7b10, 0x54c6f10)
# E8 displacement positions in other complete FDEs. No subaccount call site is used.
CALLERS = {
    "fingerprint": [(0x2c69220, 588), (0x22e6390, 64)],
    "find": [(0x2b6e2b0, 151)],
    "entry_tokens": [(0x3c10000, 2101), (0x3c10000, 2367)],
    "or_tokens": [(0x3c10000, 2109), (0x3c10000, 2375)],
    "entry_credit": [(0x22e6390, 754)],
    "or_credit": [(0x22e6390, 762)],
}
SHARDS = {
    "exact-copies": {"primary": "node115-xcopy-22f06c0", "market": "node115-xcopy-276d1d0"},
    "fp-action-dispatch": {"gather": "node115-reassess-central-2d55bf0"},
    "re-002-i11389-vendor-wave5": {"or_default": "node115-i11389-w5-indexmap-or-default-va162-26f6360"},
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def role(symbol, locations):
    if symbol in locations:
        row = locations[symbol]
        return "location:" + row["path"] + ":" + str(row["line"]) + ":" + str(row["column"])
    if "10dying_next17h" in symbol:
        return "iterator"
    if "drop_in_place$LT$trial..Owned" in symbol:
        return "drop"
    local = re.fullmatch(r"_ZN5trial(\d+)([a-z_]+)17h[0-9a-f]{16}E", symbol)
    if local:
        check(int(local[1]) == len(local[2]), "Rust name")
        return local[2]
    return symbol


def extract(directory):
    # The driver names the exact specialization. Other emitted iterator
    # functions of the same size are intentionally not interchangeable.
    functions = {}
    for path in Path(directory).glob("trial*.o"):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, size in obj.functions():
            for name in names:
                functions.setdefault(name, []).append((obj, sec, pos, size))

    def body(name):
        (obj, sec, pos, size), = functions[name]
        data = obj.section(sec)
        check(pos == 0 and size == len(data), "STT_FUNC")
        fields = [[off, kind, add, obj.symbol(sym)] for off, (kind, sym, add) in sorted(obj.relocations(sec).items())]
        return data, fields

    data, fields = body("driver")
    helpers = {}
    for _, _, _, name in fields:
        label = role(name, {})
        if label in ("iterator", "drop") and label not in helpers:
            code, refs = body(name)
            helpers[label] = dict(body=code.hex(), fields=[r[:3] for r in refs])
    return data, fields, helpers


def rebuild():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--target", "x86_64-unknown-linux-gnu",
                        "--crate-name", "trial", "-Copt-level=3", "-Coverflow-checks=yes",
                        "--crate-type=bin", "-Ccodegen-units=3", "--emit=obj", "--out-dir", tmp,
                        str(SOURCE.relative_to(ROOT) / "probe.rs")], cwd=ROOT, check=True)
        return extract(tmp)


def inputs(fresh=False):
    rows = read(SOURCE / "records.json")["records"]
    blob = bytes.fromhex((SOURCE / "rebuilt.hex").read_text())
    helpers = read(HERE / "helpers.json")
    models = {}
    for rec in rows:
        start = rec["start"]
        fields = [[x["offset"], x["kind"], x["addend"], x["symbol"]] for x in rec["relocations"]]
        offset = rec["source_offset"]
        raw = blob[offset:offset+rec["end"]-start]
        check(digest(raw) == rec["source_body_sha256"], "compiler object")
        if fresh and start == START:
            code, refs, objects = rebuild()
            check((raw, fields, helpers) == (code, refs, objects), "fresh build")
            raw, fields, helpers = code, refs, objects
        models[start] = raw, [(p, k, a, role(n, rec["compiled_locations"])) for p, k, a, n in fields]
    check(set(models) == {START, *PEERS}, "layouts")
    return models, helpers


def helper(image, data):
    raw, fields = bytes.fromhex(data["body"]), data["fields"]
    mask = set()
    for p, kind, add in fields:
        check(kind in (2, 4, 9) and add == -4 and p >= 0 and raw[p:p+4] == bytes(4), "helper field")
        mask.update(range(p, p+4))
    check(len(mask) == 4*len(fields), "helper overlap")
    found = []
    for addr, fde in image.fdes.items():
        if fde["end"]-addr != len(raw) or addr == START:
            continue
        target = image.body(addr, len(raw))
        if all(i in mask or a == b for i, (a, b) in enumerate(zip(raw, target))):
            found.append(addr)
    return sorted(found, key=lambda addr: (abs(addr-START), addr))


def callers(image, sites):
    values = set()
    for addr, p in sites:
        check(1 <= p and addr+p+4 <= image.fdes[addr]["end"], "caller extent")
        ins = image.body(addr+p-1, 5)
        dest = addr+p+4+struct.unpack_from("<i", ins, 1)[0]
        check(ins[0] == 0xe8 and dest in image.fdes, "call operand")
        values.add(dest)
    check(len(values) == 1, "caller disagreement")
    return values.pop()


def anchors(image):
    result = {}
    for name, mapping in SHARDS.items():
        rows = read(ROOT / "research/byte-windows" / (name + ".json"))["windows"]
        for label, ident in mapping.items():
            w, = [r for r in rows if r["id"] == ident]
            addr = w["start"]
            check(image.fdes[addr]["end"] == w["end"] and
                  digest(image.body(addr, w["end"]-addr)) == w["target_body_sha256"], "registered anchor")
            result[label] = addr
    return result


def peer(image, models, key):
    values = set()
    for addr in PEERS:
        raw, fields = models[addr]
        check(image.fdes[addr]["end"] == addr+len(raw), "peer extent")
        refs = [p for p, kind, add, label in fields if (kind, add, label) == key]
        check(refs, "missing peer role")
        for pos in refs:
            check(pos >= 0 and raw[pos:pos+4] == bytes(4), "peer placeholder")
            values.add(addr+pos+4+struct.unpack("<i", image.body(addr+pos, 4))[0])
    check(len(values) == 1, "peer disagreement")
    return values.pop()


def predict(image, models, helpers):
    raw, fields = models[START]
    check(len(raw) == END-START and len(fields) == 33, "extent")
    registered = anchors(image)
    matches = {name: helper(image, obj) for name, obj in helpers.items()}
    check(len(matches["iterator"]) == 3 and len(matches["drop"]) == 2, "helper census")
    out, log, previous = bytearray(raw), [], 0
    for pos, kind, add, label in fields:
        check(pos >= previous and add == -4 and raw[pos:pos+4] == bytes(4), "driver field")
        if label in CALLERS:
            addr, basis = callers(image, CALLERS[label]), "caller"
        elif label in registered:
            addr, basis = registered[label], "registered"
        elif label in matches:
            addr, basis = matches[label][0], "nearest helper"
        else:
            addr, basis = peer(image, models, (kind, add, label)), "both peers"
        check(basis == "both peers" or (kind == 4 and raw[pos-1] == 0xe8), "direct operand")
        struct.pack_into("<i", out, pos, addr+add-START-pos)
        log.append(dict(offset=pos, kind=kind, role=label, basis=basis, address=hex(addr)))
        previous = pos+4
    return bytes(out), dict(start=START, size=len(raw), offset=0, source_sha256=digest(raw),
                            linked_sha256=digest(out), target_sha256=uc.SHA256,
                            gain=sum(a != b for a, b in zip(raw, out)), counts=Counter(r["basis"] for r in log),
                            matches=matches, fields=log)


def calculate(image, fresh=False):
    body, report = predict(image, *inputs(fresh))
    check(image.fdes[START]["end"] == END and image.body(START, END-START) == body, "placement")
    return body, report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    linked, report = calculate(uc.load_target(), parser.parse_args().rebuild)
    check(linked == (HERE / "linked.bin").read_bytes() and report == read(HERE / "records.json"), "replay")
    print("Central reassessment: 2481 -> 2610 bytes, 33 fields")
