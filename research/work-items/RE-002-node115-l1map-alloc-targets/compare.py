"""Compare actual L1Map helper destinations with source-built Rust sysroot monomorphizations."""
import csv
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
ROOT_PACKET = ROOT / "research/work-items/RE-012-node115-wave20-fp-base-node-forks-census"
LINKED = ROOT / "research/work-items/RE-001-node115-l1map-linked-operands/operands.tsv"
DONOR = "833b493967f876b421e362e56afa7b071d538fcb"
DONOR_PATH = "research/work-items/RE-002-node115-wave20-sysroot-mono-census"
BASE = "90c753312bc03b9c2cc6c35598a0ba597332a463"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git_blob(rev, path):
    return subprocess.check_output(["git", "show", rev + ":" + str(path)], cwd=ROOT)


def check_old(window, pinned, read, target, compare):
    path = window["source"]["path"]
    blob = read(path)
    require(sha(blob) == pinned[path], "prior compiled source archive")
    offset = window["source"]["offset"]
    body = blob[offset:offset + len(target)]
    require(sha(body) == window["source"]["body_sha256"] and sha(target) == window["target_body_sha256"],
            "prior source or target body digest")
    ref = window["relocations"]
    evidence = read(ref["path"])
    require(sha(evidence) == pinned[ref["path"]], "prior relocation records")
    relocations = json.loads(evidence)
    for key in ref["pointer"]:
        relocations = relocations[key]
    result = compare(body, target, relocations)
    require(result["relocation_qualified"], "prior callee comparison")
    return window["id"]


def main():
    source, deps, outdir = map(Path, sys.argv[1:])
    # Load only the exact helper census from the licensed source commit.
    script = source / "census.py"
    require(script.read_bytes() == git_blob(DONOR, DONOR_PATH + "/census.py"), "source inspector")
    mono = runpy.run_path(str(script))
    root = runpy.run_path(str(ROOT_PACKET / "census.py"))
    image, _, text = root["load_target"]()
    fdes = root["text_fdes"](image)
    candidates = defaultdict(list)
    templates = mono["parse_templates"](deps)
    for item in templates.values():
        candidates[len(item["body"])].append(item)
    with LINKED.open() as stream:
        direct = defaultdict(list)
        for edge in csv.DictReader(stream, delimiter="\t"):
            if edge["observation"].startswith("helper "):
                direct[int(edge["linked_target"], 16)].append([edge["root"], edge["field"]])
    require(len(direct) == 105 and sum(map(len, direct.values())) == 110, "root operand denominator")
    require(LINKED.read_bytes() == git_blob(BASE, LINKED.relative_to(ROOT)), "recorded callers")
    registry = json.loads(git_blob(BASE, "research/byte-windows.json"))
    previous = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}
    read = lru_cache(maxsize=None)(lambda path: git_blob(BASE, path))
    donor_registry = json.loads(git_blob(DONOR, "research/byte-windows.json"))
    donor_windows = {w["start"]: w for w in donor_registry["windows"] if w["target"] == "node115"}
    rows, new = [], []
    archive = bytearray()
    offsets = {}
    for addr, sites in sorted(direct.items()):
        end = fdes[addr]
        offset = addr - text["address"] + text["offset"]
        target = image[offset:offset + end - addr]
        old = previous.get(addr)
        row = dict(start=addr, end=end, callers=sites)
        if old:
            require(old["end"] == end, "registered extent")
            row["previous_window"] = check_old(old, registry["evidence_sha256"], read, target, root["compare"])
        hits = []
        for item in candidates[len(target)]:
            verdict = root["compare"](item["body"], target, item["relocations"])
            if verdict["relocation_qualified"]:
                hits.append((item, verdict))
        require(len(hits) <= 1, "multiple distinct source templates")
        if hits:
            item, verdict = hits[0]
            row["matched_template"] = item["symbol"]
            if not old:
                require(item["dependency"] == "rust-alloc", "allocation helper attribution")
                body = item["body"]
                key = sha(body)
                original = donor_windows[addr]
                require(original.get("dependency") == "rust-alloc" and original["end"] == end
                        and original["source"]["body_sha256"] == key
                        and original["target_body_sha256"] == sha(target), "source commit comparison")
                masked = item["masked"]
                control_pos = next(i for i in range(len(body)) if i not in masked)
                changed = bytearray(body)
                changed[control_pos] ^= 1
                require(not root["compare"](changed, target, item["relocations"])["relocation_qualified"],
                        "changed opcode accepted")
                require(addr + 1 not in fdes, "shifted callee unexpectedly owns an FDE")
                if key not in offsets:
                    offsets[key] = len(archive)
                    archive.extend(body)
                new.append(dict(id=original["id"], start=addr, end=end, symbol=item["symbol"],
                                family=mono["demangle"](item["symbol"]),
                                source_offset=offsets[key], source_body_sha256=key,
                                target_body_sha256=sha(target), relocations=item["relocations"],
                                changed_byte_control_offset=control_pos,
                                raw_equal_bytes=verdict["raw_equal_bytes"], relocation_bytes=verdict["relocation_bytes"]))
        rows.append(row)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "bodies.bin").write_bytes(archive)
    doc = dict(target_sha256=sha(image), source_commit=DONOR, registry_baseline=BASE,
               candidate_templates=len(templates), call_targets=rows, new_windows=new)
    (outdir / "comparisons.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"{len(direct)} helper entries, {sum('previous_window' in r for r in rows)} prior windows, "
          f"{len(new)} additional complete compiled bodies, {sum(x['end']-x['start'] for x in new)} bytes")


if __name__ == "__main__":
    main()
