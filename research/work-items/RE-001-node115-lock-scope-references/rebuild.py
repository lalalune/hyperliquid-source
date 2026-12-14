"""Place LockId::track references from one separate node #115 wrapper."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-001-node115-foundation-lock-scopes"
sys.path.insert(0, str(ROOT / "tools"))
from abci_preflight_result115 import read_va
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SCOPE = runpy.run_path(str(SOURCE / "verify.py"))
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = "501ba1f3b268e61a3487461018485b858ad19c9a0345588bd7c3bbbb3267e2c4"
RECORDS = "faf362fe5a8bb881af1edc241a57f7a7dc17b8b80e3efd95ea67420ec80063bb"
ORIGINAL = "83b370a932db2552f289df237955ff8cb73028fb34eb4f51dcc73e857d85878e"
ANCHOR = 0x29B30C0


def digest(data):
    return sha256(data).hexdigest()


def check(path, pin):
    data = path.read_bytes()
    require(digest(data) == pin, f"changed {path.name}")
    return data


def encode(value):
    return (json.dumps(value, indent=1, sort_keys=True) + "\n").encode()


def compile_records(directory):
    """Read only the two offline Rust builds. Group functions by unlinked contents."""
    report, roles, raw = {}, {}, {}
    for variant in ("generic", "concrete"):
        build = directory / variant
        index, symbols = SCOPE["release"]["inputs"](build)
        units = {p.name: digest(p.read_bytes()) for p in sorted(build.glob("driver.driver.*.rcgu.o"))}
        require(len(units) == 2, "driver units")
        entries = []
        for name, (obj, sec) in sorted(index.items()):
            code = obj.data[sec]
            if "LockId5track17" not in name or len(code) <= 2000:
                continue
            key = digest(code)
            record = dict(symbol=name, length=len(code), sha256=key)
            entries.append(record)
            if variant == "generic":
                continue
            require(key not in raw, "ambiguous compiler section")
            raw[key] = code
            relocations = SCOPE["fields"](obj, sec)
            labels = []
            for f, (p, k, add, (label, _, _)) in zip(relocations, obj.operands(sec), strict=True):
                require((p, k, add) == (f["offset"], f["kind"], -4) and f["addend"] == add
                        and code[p:p+4] == bytes(4) and k in (2, 4, 9, 22), "compiler operand")
                if "SpecFromIter" in label:
                    helper, section = index[label]
                    body = helper.data[section]
                    require(k == 4 and len(body) == 509, "collector")
                    aliases = dict(sha256=digest(body), fields=list(helper.operands(section)))
                    require(report.setdefault("collector", aliases) == aliases, "collector alias")
                    record["collector_symbol"] = label
                    label = "collector"
                if k == 22:
                    owner, section, start, size = symbols[label]
                    if "lock_id4HELD" in label:
                        require((start, size) == (0, 40) and section.startswith(".tdata.")
                                and owner.data[section] == struct.pack("<5Q", 0, 0, 8, 0, 0), "held TLS")
                    else:
                        require("rayon_core8registry19WORKER_THREAD_STATE" in label
                                and (section, start, size) == (".tbss." + label, 0, 8), "worker TLS")
                labels.append(label)
            require(labels.count("collector") == 1 and len(labels) == 77, "scope operands")
            record["labels"] = labels
            roles[key] = (relocations, labels)
        require(len(entries) == 12, "scope count")
        report[variant] = dict(units=units, scopes=entries)
        print(variant, sorted(e["length"] for e in entries))
    return report, roles, raw


def write_field(out, a, f, dest):
    p = f["offset"]
    require(out[p:p+4] == bytes(4), "nonzero input")
    if f["kind"] == 22:
        # Initial-exec mov T@gottpoff(%rip),%reg -> local-exec mov $T@tpoff,%reg.
        rex, op, modrm = out[p-3:p]
        require(f["relaxation"] == "gottpoff-ie-le" and rex in (0x48, 0x4c)
                and op == 0x8b and modrm & 0xc7 == 5, "TLS register load")
        out[p-3:p] = bytes((0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | ((modrm >> 3) & 7)))
        value = dest
    else:
        value = dest + f["addend"] - (a + p)
    struct.pack_into("<i", out, p, value)


def predict(source, a, fields, labels, table, shift=0):
    out, remaining, resolved = bytearray(source), [], []
    for f, label in zip(fields, labels, strict=True):
        key = (f["kind"], label)
        if key in table:
            write_field(out, a, f, table[key] + shift)
            resolved.append(f)
        else:
            require(key[0] == 4 and label.startswith(("_ZN6driver5drive", "_ZN6driver3ret")),
                    "unknown shared symbol")
            remaining.append(f)
    require(len(remaining) in (0, 2), "application call pair")
    return bytes(out), remaining, resolved


def rebuild(directory, registry):
    compiler, roles, raw = compile_records(directory)
    archive = json.loads(check(SOURCE / "records.json", RECORDS))
    blob = bytes.fromhex(check(SOURCE / "rebuilt.hex", ORIGINAL).decode())
    require(archive["target_sha256"] == NODE, "wrong original target")
    reg = json.loads(check(registry, REGISTRY))
    live = {w["start"]: w for w in reg["windows"] if w["target"] == "node115"}
    image = check(ROOT / "artifacts/node/115/hl-node", NODE)
    secs = sections(image)
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    rows = {}
    for i, r in enumerate(archive["records"]):
        a, z, key = r["start"], r["end"], r["source_body_sha256"]
        w, p = live[a], r["source_offset"]
        require(w["component"] == "foundation" and not w.get("dependency")
                and z == frames[a]["end"] == w["end"] and a not in rows
                and w["target_body_sha256"] == r["target_body_sha256"]
                and w["source"]["path"] == str(SOURCE.relative_to(ROOT) / "rebuilt.hex")
                and w["source"]["body_sha256"] == key and w["source"]["offset"] == p
                and w["relocations"] == dict(path=str(SOURCE.relative_to(ROOT) / "records.json"),
                                            pointer=["records", i, "relocations"])
                and raw[key] == blob[p:p+z-a] and roles[key][0] == r["relocations"], "original scope")
        rows[a] = key
    starts = sorted(rows)
    require(len(starts) == 58 and all(frames[a]["end"] <= b for a, b in zip(starts, starts[1:])),
            "overlapping scopes")

    def captured(a):
        target = read_va(image, secs, a, frames[a]["end"]-a, True)
        require(digest(target) == live[a]["target_body_sha256"], "target digest")
        return target

    # The only .text input to the predictions. No archived destination participates.
    anchor = captured(ANCHOR)
    key = rows[ANCHOR]
    fields, labels = roles[key]
    table = {}
    for f, label in zip(fields, labels, strict=True):
        p, kind = f["offset"], f["kind"]
        disp, = struct.unpack_from("<i", anchor, p)
        dest = disp if kind == 22 else ANCHOR + p + disp - f["addend"]
        require(table.setdefault((kind, label), dest) == dest, "ambiguous witness")
    require(len(table) == 37 and predict(raw[key], ANCHOR, fields, labels, table)[0] == anchor, "witness")
    require({d for (k, _), d in table.items() if k == 22} == {-0x1180, -0x488}, "TLS offsets")
    plans = {a: predict(raw[h], a, *roles[h], table) for a, h in rows.items() if a != ANCHOR}
    print("reserved", hex(ANCHOR), "bindings", len(table), "plans frozen", len(plans))

    code, previous, records = bytearray(), [], []
    totals, kinds = Counter(), Counter()
    for a, (placed, remaining, resolved) in sorted(plans.items()):
        h = rows[a]
        target = captured(a)
        metrics = compare(placed, target, remaining)
        require(metrics["relocation_qualified"] and metrics["raw_equal"] == (not remaining), "unplaced difference")
        shifted = predict(raw[h], a, *roles[h], table, shift=8)[0]
        for f in resolved:
            p = f["offset"]
            require(shifted[p:p+4] != target[p:p+4], "shifted field survived")
            kinds[f["kind"]] += 1
        before = sum(x == y for x, y in zip(raw[h], target, strict=True))
        totals.update(raw_before=before, raw_after=metrics["raw_equal_bytes"], bytes=len(target),
                      complete=int(not remaining), assigned=len(resolved), remaining=len(remaining))
        old = live[a]
        previous.append(old)
        records.append(dict(id=old["id"], start=a, end=old["end"], fde=frames[a]["fde"],
                            source_offset=len(code), unlinked_sha256=h, source_body_sha256=digest(placed),
                            target_body_sha256=digest(target), raw_before=before, shifted_sha256=digest(shifted),
                            comparison=metrics, relocations=remaining))
        code.extend(placed)
    print("retained", dict(totals), "kinds", dict(kinds))

    rejected, trials = {}, bytearray()
    for va, r in archive["negative"].items():
        a, source = int(va, 16), bytes.fromhex(r["source_hex"])
        h = digest(source)
        require(raw[h] == source and roles[h][0] == r["relocations"] and frames[a]["end"] == a + 2493,
                "owned layout")
        target = read_va(image, secs, a, 2493, True)
        require(digest(target) == r["target_sha256"], "owned target")
        trial, remaining, _ = predict(source, a, *roles[h], table)
        result = compare(trial, target, remaining)
        require(result["non_relocation_difference_offsets"] == r["offsets"] == [31, 32]
                and source[28:33] == bytes.fromhex("807e200175") and target[28:33] == bytes.fromhex("807e200074"),
                "owned guard")
        rejected[va] = dict(fde=frames[a]["fde"], offset=len(trials), trial_sha256=digest(trial),
                            unlinked_sha256=h,
                            target_body_sha256=digest(target), comparison=result, relocations=remaining)
        trials.extend(trial)
    require(len(rejected) == 12, "negative controls")
    print("unregistered owned captures", len(rejected), "differ at +31 and +32 outside remaining calls")
    report = dict(target_sha256=NODE, registry_sha256=REGISTRY, source_records_sha256=RECORDS,
                  anchor=ANCHOR, anchor_fde=frames[ANCHOR]["fde"], anchor_sha256=digest(anchor),
                  anchor_source_sha256=key, bindings=[[k, s, d] for (k, s), d in sorted(table.items())],
                  totals=totals, kinds=kinds, records=records, rejected=rejected)
    return {"compiler.json": encode(compiler), "previous.json": encode(previous),
            "comparison.json": encode(report), "placed.bin": bytes(code), "rejected.bin": bytes(trials)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, content in rebuild(args.build, args.registry).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed output " + name)
        print(digest(content), name)
