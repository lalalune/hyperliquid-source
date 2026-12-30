"""Compare the actual compiler and linked records from four RE-008 Rust probes."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import unwind_compare_115 as uw
from unwind_compare_115 import require

ITEMS = ROOT / "research/work-items"
RELEASE = "out/x86_64-unknown-linux-gnu/release/"
PROBES = [
    ("global-vote-53b2db0", RELEASE + "alt-action-harness", "deps/alt_action_harness-*.rcgu.o"),
    ("vote-payment-5afe850", RELEASE + "consensus_rmp_batch31", "deps/consensus_rmp_batch31-*.consensus*.rcgu.o"),
    ("heartbeat-drop-5a53da0", "limited/beat7", "beat7.beat7*.rcgu.o"),
    ("heartbeat-collect-5b72830", "primary/query9", "query9.query9*.rcgu.o"),
]


def writers(packet, base):
    # Same object body, two symbols. Repeat the helper comparison with
    # full symbol names before looking up either frame in the linked ELF.
    m = runpy.run_path(str(packet / "census.py"))
    image = m["Image"](m["NODE"].read_bytes())
    shared, funcs = m["load"](base)
    names = [n for n in funcs if "VoteGlobalAction" in n and "9serialize17h" in n
             and len(funcs[n][0][0]) > 5000]
    require(len(names) == 2, "writer count")
    selected = {}
    for va, *_ in m["CASES"]:
        scores = [(m["inspect"](image, va, *funcs[n][0], shared, funcs)[0]["qualified"], n)
                  for n in names]
        require(scores[0][0] != scores[1][0], "writer ambiguity")
        selected[va] = max(scores)[1]
    require(set(selected.values()) == set(names), "writer reused")
    return selected


def lookup(directory, pattern, names):
    found = {}
    for path in sorted(directory.glob(pattern)):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        obj = uw.Object(data)
        for aliases, section, pos, size in obj.functions():
            for name in names.intersection(aliases):
                require(name not in found, "repeated definition")
                found[name] = obj, section, pos, size
    require(set(found) == names, names - set(found))
    return found


def compare(target, base, probe):
    slug, exe, pattern = probe
    packet = ITEMS / ("RE-008-i3926-" + slug)
    data = json.loads((packet / "census.json").read_bytes())
    require(data["target_sha256"] == uw.SHA256, "census digest")
    rows = data["records"]
    names = writers(packet, base) if slug.startswith("global") else {r["start"]: r["symbol"] for r in rows}
    image = uw.Image((base / exe).read_bytes())
    found = lookup((base / exe).parent, pattern, set(names.values()))
    for row in rows:
        va = row["start"]
        name = names[va]
        obj, sec, offset, size = found[name]
        body, fields = obj.body(sec, offset, size)
        want = target.frame(va)
        match = obj.frame(sec, offset)
        addr = image.symbols[name]
        linked = image.frame(addr)
        require(size == row["end"] - va == want["range"] == match["range"] == linked["range"], "extent")
        raw = target.body(va, size)
        placed = image.body(addr, size)
        require(sha256(raw).hexdigest() == row["target_body_sha256"], "target bytes")
        require(sha256(body).hexdigest() == row["source_body_sha256"], "source bytes")
        require(fields == tuple((f["offset"], f["width"]) for f in row["relocations"]), "field drift")
        require(uw.same_code(body, fields, raw) and uw.same_code(placed, fields, raw), "text drift")
        reloc = obj.relocations(sec)
        for f in row["relocations"]:
            kind, _, add = reloc[offset + f["offset"]]
            require((kind, add) == (f["kind"], f["addend"]), "type or addend")
        require(not uw.differences(match, linked), "link changed unwind fields")
        control = exe == "primary/query9"
        if control:
            require(uw.cause(match, want) == "padding" and
                    match["cfa"] == want["cfa"] + bytes(4), "expected four trailing nops")
        else:
            require(not uw.differences(match, want), "unwind mismatch")
        for frame in (match, linked):
            require(frame["sites"] == want["sites"] and frame["filters"] == want["filters"],
                    "LSDA decoding drift")
        results = {
            "start": hex(va), "end": hex(va + size), "probe": exe,
            "target_fde": hex(want["fde"]), "target_cie": hex(want["cie_va"]),
            "target_lsda": hex(want["lsda_va"]) if want["lsda_va"] else None,
            "object_sha256": sha256(body).hexdigest(), "target_sha256": sha256(raw).hexdigest(),
            "object_status": uw.cause(match, want), "linked_status": uw.cause(linked, want),
            "fields": len(fields), "target": {k: want[k] for k in (*uw.FIELDS, "sites", "filters")},
            "compiled_cfa": match["cfa"], "sites": call_sites(raw, va, want),
            "controls": controls(want),
        }
        if va == 0x5b72830:
            if not control:
                m = runpy.run_path(str(packet / "census.py"))
                im = m["Image"](m["NODE"].read_bytes())
                funcs, root = m["objects"]((base / exe).parent)
                require(name == root, "collector symbol")
                rebuilt, calls = m["validate"](im, va, funcs, root)
                m["linked_calls"](base / exe, root, funcs[root])
                m["reserve"](im, funcs, calls[m["RESERVE"]])
                results["callees"] = rebuilt["helpers"]
            results["collector_symbols"] = [
                obj.symbol(reloc[offset + at][1]) for at, _ in fields
            ]
            places = list(obj.frame_places())
            require(places[-1] == (sec, offset), "collector is not the last FDE")
            results["frame_count"] = len(places)
            results["collector_fde_offset"] = obj._sites[sec, offset][1]
        print(hex(va), size, "local", hex(addr), "object", results["object_status"],
              "linked", results["linked_status"], "calls in LSDA rows",
              sum(len(site["calls"]) for site in results["sites"]), "controls", results["controls"])
        yield results


def call_sites(raw, va, frame):
    if not frame["sites"]:
        return []
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(raw, va))
    require(sum(i.size for i in ins) == len(raw), "incomplete decode")
    boundaries = {i.address - va for i in ins} | {len(raw)}
    out = []
    for start, size, pad, action in frame["sites"]:
        stop = start + size
        require(start in boundaries and stop in boundaries and pad in boundaries and pad < len(raw),
                (va, start, stop, pad))
        calls = [hex(i.address) for i in ins if start <= i.address - va < stop and i.mnemonic == "call"]
        out.append(dict(start=hex(va + start), end=hex(va + stop), calls=calls,
                        landing=hex(va + pad) if pad else None, action=action))
    return out


def controls(frame):
    # Compare strict fields before interpreting padding. Mutate every byte
    # of each resolved payload, including any surviving DW_CFA_nop.
    count = 0
    for field in ("cie", "cfa", "lsda"):
        for i in range(len(frame[field] or b"")):
            altered = bytearray(frame[field])
            altered[i] ^= 1
            require(uw.differences(dict(frame, **{field: bytes(altered)}), frame) == [field], field)
            count += 1
    for field, bad in (("range", frame["range"] - 1), ("personality", "wrong"), ("types", ("wrong",))):
        require(uw.differences(dict(frame, **{field: bad}), frame) == [field], field)
        count += 1
    return count


if __name__ == "__main__":
    target = uw.load_target()
    print(uw.SHA256)
    records = []
    for probe, path in zip(PROBES, sys.argv[1:], strict=True):
        records.extend(compare(target, Path(path), probe))
    slug, _, pattern = PROBES[-1]
    records.extend(compare(target, Path(sys.argv[-1]), (slug, "five/query9", pattern)))
    require(len(records) == 8 and len({r["start"] for r in records}) == 7, "extent count")
    require(records[-2]["collector_symbols"] == records[-1]["collector_symbols"], "callee drift")
    report = dict(target_sha256=uw.SHA256, records=records)
    encoded = json.dumps(report, default=bytes.hex, indent=2) + "\n"
    require(encoded == Path(__file__).with_name("records.json").read_text(encoding="utf-8"), "record drift")
