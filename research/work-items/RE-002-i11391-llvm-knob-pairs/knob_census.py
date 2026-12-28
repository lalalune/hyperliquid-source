#!/usr/bin/env python3
"""Census of the LLVM options that node #115 work-item recipes pass through `-C llvm-args`.

    knob_census.py [--write]

A recipe file is a *.sh, *.py or *.toml file under research/work-items/<packet>/ (any depth).
For each knob it records the packets whose recipes name it, the literal numeric values given,
and the #115 byte windows of research/byte-windows registered with a source or evidence
path inside such a packet. Naming a knob does not show that a window needs it: a recipe can
also name a value it tested and rejected. This packet (RE-002-i11391-llvm-knob-pairs) and
RE-002-i11391-package-override-pairs are excluded, since they test the knobs. Reads files only.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require  # noqa: E402

OUT = HERE / "knob-census.json"
KNOBS = ("inline-threshold", "import-instr-limit", "inline-cold-callsite-threshold",
         "inlinehint-threshold", "inlinecold-threshold")
DEFAULTS = {"inline-threshold": "250 at opt-level 3 when unset (LLVM OptAggressiveThreshold; the option's own default 225 applies below O3)",
            "import-instr-limit": 100, "inline-cold-callsite-threshold": 45,
            "inlinehint-threshold": 325, "inlinecold-threshold": 45}
PAT = re.compile(r"llvm-args=-{1,2}([a-z][a-z0-9-]*)(?:=([0-9]+))?")
SKIP = {"RE-002-i11391-llvm-knob-pairs", "RE-002-i11391-package-override-pairs"}


def census():
    wi = ROOT / "research/work-items"
    knob_packets = defaultdict(set)
    values = defaultdict(Counter)
    any_llvm_args = set()
    packets = sorted(p.name for p in wi.iterdir() if p.is_dir())
    for name in packets:
        if name in SKIP:
            continue
        for f in sorted((wi / name).rglob("*")):
            if f.suffix not in (".sh", ".py", ".toml") or not f.is_file():
                continue
            for m in PAT.finditer(f.read_text(errors="replace")):
                any_llvm_args.add(name)
                k = m.group(1)
                if k in KNOBS:
                    knob_packets[k].add(name)
                    if m.group(2) is not None:
                        values[k][int(m.group(2))] += 1
    reg = load_registry(ROOT)
    win_by_packet = defaultdict(list)
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        paths = {w.get("evidence") or "", (w.get("source") or {}).get("path") or ""}
        owners = {p.split("/")[2] for p in paths if p.startswith("research/work-items/") and p.count("/") >= 3}
        for o in owners:
            win_by_packet[o].append(w)

    def windows(names):
        seen = {}
        for n in names:
            for w in win_by_packet.get(n, ()):
                seen[w["id"]] = w["end"] - w["start"]
        return len(seen), sum(seen.values())

    all_node = {w["id"]: w["end"] - w["start"] for w in reg["windows"] if w.get("target") == "node115"}
    head = subprocess.run(["git", "rev-parse", "--short=10", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    out = {"base_commit": head, "packets_scanned": len(packets) - len(SKIP & set(packets)),
           "packets_with_any_llvm_args": len(any_llvm_args),
           "node115_windows": len(all_node), "node115_window_bytes": sum(all_node.values()),
           "knobs": {}}
    nw, nb = windows(any_llvm_args)
    out["windows_backed_by_packets_with_any_llvm_args"] = {"windows": nw, "bytes": nb}
    union = set().union(*knob_packets.values())
    nw, nb = windows(union)
    out["windows_backed_by_packets_naming_a_tested_knob"] = {"windows": nw, "bytes": nb}
    for k in KNOBS:
        nw, nb = windows(knob_packets[k])
        out["knobs"][k] = {"default": DEFAULTS[k], "packets": len(knob_packets[k]),
                           "packets_with_registered_windows": sum(1 for n in knob_packets[k] if win_by_packet.get(n)),
                           "registered_windows": nw, "registered_window_bytes": nb,
                           "literal_values": {str(v): c for v, c in sorted(values[k].items())}}
    return out


def main(argv):
    res = census()
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for k, d in res["knobs"].items():
        top = sorted(d["literal_values"].items(), key=lambda kv: -kv[1])[:6]
        print(f"{k:32s} packets {d['packets']:4d}  with windows {d['packets_with_registered_windows']:4d}  "
              f"windows {d['registered_windows']:6d} ({d['registered_window_bytes']} B)  top {top}")
    print("any llvm-args:", res["packets_with_any_llvm_args"], res["windows_backed_by_packets_with_any_llvm_args"],
          "of", res["node115_windows"], res["node115_window_bytes"])
    if "--write" in argv:
        OUT.write_text(text)
        print("wrote", OUT.name)
    else:
        require(OUT.exists(), "no knob-census.json")
        rec = json.loads(OUT.read_text())
        rec["base_commit"] = res["base_commit"]
        print("knob-census.json", "OK" if rec == res else "differs from this tree (work items or registry changed)")


if __name__ == "__main__":
    main(sys.argv[1:])
