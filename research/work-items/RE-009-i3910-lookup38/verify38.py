"""Verify blind placement, the compiler side and unwind metadata for one complete reader."""
from collections import Counter
from pathlib import Path
import copy
import json
import struct
import sys

import capstone
import numpy as np
from elftools import __version__ as elf_version
from model38 import ENTRY, HERE, INDEX, LENGTH, SHA, compiler, digest, encode, load, refs, require
from solve38 import reject, solve
from rust38 import frame_dict
from replay import check_link, score, verify


def same(a, b):
    require(a == b, "comparison")


def validate_previous(base, actual):
    prior = load(HERE/"previous.json")
    require((prior["start"], prior["end"], prior["component"], prior["id"]) ==
            (ENTRY, ENTRY+LENGTH, "evm", "elf-rmp-message-readers-1a17fb0"), "identity")
    src = prior["source"]
    raw = Path(src["path"]).read_bytes()
    same(raw[src["offset"]:src["offset"]+src["length"]], base)
    same(src["body_sha256"], digest(base))
    same(prior["target_body_sha256"], digest(actual))
    same(prior["relocations"]["pointer"], ["models", 2468, "fields"])
    diff = [i for i, (a, b) in enumerate(zip(base, actual, strict=True)) if a != b]
    require(len(diff) == 321, "prior equality")
    return diff


def check_history(target, base):
    rows = [r for r in load(INDEX/"children.json") if r["start"] == hex(ENTRY)]
    links = load(INDEX/"links.json")
    summary = {}
    for row in rows:
        name = row["harness"].split("/")[-1]
        package = links[name]
        link, = [r for r in package["matches"] if r["node_window"] == hex(ENTRY)]
        first = link["offset"]
        data = [(INDEX/file).read_bytes()[first:first+LENGTH] for file in ("object.bin", "linked.bin")]
        same(base, data[0])
        check_link(row, link, *data)
        verify.check(target, row)
        require(score(row) == 72 and [f["class"] for f in row["fields"] if f["class"] not in refs.SAME]
                == ["position"]*11, "retain older negative results")
        summary[name] = dict(elf=package["sha256"], reader=hex(link["start"]), score=score(row))
    require(set(summary) == {"native", "omitted", "siblings"}, "historical links")
    print("index-reference", {k: v["score"] for k, v in summary.items()}, "of 83")
    return summary


def rust_caller(caller, info):
    x = bytes.fromhex(caller["body"])
    pc = caller["link_field"]
    require(len(x) == caller["bytes"] == 413 and x[pc-1] == 0xe8, "actual wrapper")
    require(caller["start"]+pc+4+struct.unpack_from("<i", x, pc)[0] == info["start"], "Rust call binding")
    ops = {a: (op, arg) for a, _, op, arg in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm_lite(x, 0)}
    require(ops[0x3a] == ("mov", "word ptr [rsp + 0x42], 0x20") and pc == 0x4e
            and ops[0x52] == ("cmp", "byte ptr [rsp + 0x60], 9")
            and ops[0x59] == ("movups", "xmm0, xmmword ptr [rsp + 0x68]"), "wrapper depth and tag")


def check_links(target, base, inputs):
    expected = {"trial": (66, [702, 734, 780, 235], 72), "jem": (73, [702, 734, 780, 56], 68),
                "scalars": (83, [699, 734, 798, 56], 72), "linked": (83, [699, 734, 798, 56], 68)}
    builds = load(HERE/"compiler.json")
    require(set(builds) == set(expected), "profiles")
    summary = {}
    previous = set()
    for mode, (points, sizes, cfa) in expected.items():
        pack = builds[mode]
        row, link = pack["row"], pack["link"]
        raw = bytes.fromhex(pack["raw"])
        verify.check(target, row)
        check_link(row, link, base, raw)
        same(pack["prelink"]["object_sha256"], link["object_sha256"])
        same(pack["prelink"]["symbol"], link["symbol"])
        same(pack["prelink"]["frame"], pack["linked_frame"])
        same(len(bytes.fromhex(pack["linked_frame"]["cfa"])), cfa)
        same([(r["offset"], r["kind"], r["object_addend"]) for r in link["fields"]], inputs["relocs"])
        for name in ("library", "prelink"):
            if name in pack:
                same(bytes.fromhex(pack[name]["body"]), base)
                same(encode(pack[name]["relocs"]), encode(inputs["relocs"]))
        calls = {r["offset"]: r["function"] for r in link["fields"] if "function" in r}
        same([calls[o][1] for o in (0xa8, 0x12e, 0x93b, 0x1128)], sizes)
        passed = {f["offset"] for f in row["fields"] if f["class"] in refs.SAME}
        require(score(row) == points == len(passed) and previous <= passed, "score or regression")
        previous = passed
        summary[mode] = dict(probe=pack["probe_sha256"], reader=hex(link["start"]),
                             cfa=cfa, score=points, classes=dict(Counter(f["class"] for f in row["fields"])),
                             misses=[hex(f["offset"]) for f in row["fields"] if f["offset"] not in passed])
        print(mode, hex(link["start"]), f"{points}/83", "sizes", sizes, "CFA", cfa)
    neg = builds["trial"]["unretained"]
    require(len(bytes.fromhex(neg["body"])) == neg["bytes"] == neg["frame"]["range"] == 5408
            and len(neg["relocs"]) == 79 and digest(bytes.fromhex(neg["body"])) == neg["sha256"],
            "no retained invalid_length")
    pack = builds["linked"]
    row, info = pack["row"], pack["link"]
    same([row], load(HERE/"records.json"))
    rust_caller(pack["caller"], info)
    detached = load(HERE/"detached.json")
    for a, b, link in zip(detached["fields"], row["fields"], info["fields"], strict=True):
        require(all(a[k] == b[k] for k in ("kind", "delta", "offset", "compiled"))
                and a["addend"] == link["object_addend"], "compiler-only detach")
    # The actual same-size 734-byte failure stays visible.
    old, fresh = (next(f for f in builds[p]["row"]["fields"] if f["offset"] == 0x12e)
                  for p in ("jem", "linked"))
    require(old["compiled"]["sha256"] != fresh["compiled"]["sha256"]
            and (old["class"], fresh["class"]) == ("other", "code"), "same size control")
    bad = copy.deepcopy(builds["jem"]["row"])
    next(f for f in bad["fields"] if f["offset"] == 0x12e)["class"] = "code"
    reject(lambda: verify.check(target, bad))
    bad = copy.deepcopy(info)
    next(r for r in bad["fields"] if "got" in r)["got"][1] = 0
    reject(lambda: check_link(row, bad, base, bytes.fromhex(pack["raw"])))
    bad = copy.deepcopy(pack["caller"])
    bad["start"] += 1
    reject(lambda: rust_caller(bad, info))
    return pack, summary


def exception(target, pack):
    actual = target.elf.frame(ENTRY)
    linked = pack["linked_frame"]
    same(encode(frame_dict(actual)), encode(linked))
    require(len(actual["sites"]) == 14 and len(actual["cfa"]) == 68 and len(actual["lsda"]) == 89,
            "unwind lengths")
    raw = target.elf._record_bytes(actual["fde"])
    cie = target.elf._record_bytes(actual["cie_va"])
    slot = target.elf.cies[actual["cie_va"]]["personality_slot"]
    require(slot == 0x64efa28 and target.node.pointer[slot] == 0x5cad7b0
            and linked["personality"] == "rust_eh_personality", "personality")
    require(len(cie) == 32 and len(raw) == 84 and raw[12:16] == struct.pack("<I", LENGTH), "extent")
    def cleared(data, holes):
        image = bytearray(data)
        for i, j in holes:
            image[i:j] = bytes(j-i)
        return bytes(image)

    fde = [(4, 12), (17, 21)]
    same(cleared(cie, [(19, 23)]), bytes.fromhex(linked["cie"]))
    for role in ("library", "prelink"):
        item = pack[role]
        same(item["frame"], linked)
        same(cleared(raw, fde), cleared(bytes.fromhex(item["fde"]), fde))
        section = bytes.fromhex(item["exception_section"])
        require(len(section) == 92 and section[:89] == bytes.fromhex(linked["lsda"]), "physical table")
        same(target.read(actual["lsda_va"], len(section)), section)
    for i in range(14):
        bad = copy.deepcopy(linked)
        bad["sites"][i][2] += 1
        reject(lambda: same(encode(frame_dict(actual)), encode(bad)))
    for field in ("cfa", "cie", "lsda"):
        b = bytes.fromhex(linked[field])
        for i in range(len(b)):
            changed = b[:i]+bytes([b[i] ^ 1])+b[i+1:]
            reject(lambda: same(actual[field], changed))
    reject(lambda: same(target.read(actual["lsda_va"]+1, len(section)), section))
    print("FDE", hex(actual["fde"]), "CIE", hex(actual["cie_va"]), "LSDA", hex(actual["lsda_va"]),
          "14 sites, 92 physical bytes", digest(section))
    return dict(fde=hex(actual["fde"]), cie=hex(actual["cie_va"]), lsda=hex(actual["lsda_va"]),
                personality_slot=hex(slot), personality=hex(target.node.pointer[slot]),
                fde_skip=fde, cie_skip=[[19, 23]], cfa_bytes=68, sites=14,
                logical=89, physical=92, physical_sha256=digest(section))

def validate(placed, actual, predictions):
    same(placed, actual)
    for r in predictions:
        off = r["offset"]
        disp, = struct.unpack_from("<i", actual, off)
        same(ENTRY+off+4+disp, int(r["destination"], 16))


def main():
    print("#115", SHA)
    print("Python", sys.version.split()[0], "numpy", np.__version__, "Capstone", capstone.__version__,
          "pyelftools", elf_version)
    inputs = compiler()
    base = bytes.fromhex(inputs["reader"]["body"])
    placed, log = solve(inputs, 0xcc)
    # The second fill and every solver control run before measured comparison.
    second, other = solve(inputs, 0x90)
    same(placed, second)
    same(encode(log), encode(other))
    counts = Counter()
    for group in log["brackets"].values():
        counts.update(group["leave_one_out"])
    require(len(log["anchors"]) == 208 and len(log["brackets"]) == 21
            and counts == {"same": 3561, "abstain": 193}, "peer calibration")
    print("two sealed passes", len(log["anchors"]), "anchors", len(log["brackets"]), "roles", dict(counts))
    print("census", {k: v for k, v in log["census"].items() if "sha256" not in k})
    predicted = log["predictions"]
    print("predictions", dict(Counter(p["rule"] for p in predicted)))
    require(len(predicted) == 83 and [p["offset"] for p in predicted] == [r[0] for r in inputs["relocs"]],
            "complete prediction inventory")
    # Only comparison below this point uses the target's raw text and classified records.
    target = refs.Target()
    require(digest(target.elf.data) == SHA, "target")
    actual = target.elf.body(ENTRY, LENGTH)
    validate(placed, actual, predicted)
    diff = validate_previous(base, actual)
    require(set(diff) <= {r["offset"]+j for r in predicted for j in range(4)}, "unmasked difference")
    print("raw", LENGTH-len(diff), "to", LENGTH, "/", LENGTH, "no masks", digest(placed))
    for i in range(LENGTH):
        changed = placed[:i]+bytes([placed[i] ^ 1])+placed[i+1:]
        reject(lambda: validate(changed, actual, predicted))
    for field in predicted:
        bad = dict(field, destination=hex(int(field["destination"], 16)+1))
        reject(lambda: validate(placed, actual, [bad]))
    for delta in (-1, 1):
        reject(lambda: validate(placed, target.read(ENTRY+delta, LENGTH), predicted))
    reject(lambda: validate(placed[:-1], actual, predicted))
    history = check_history(target, base)
    pack, profiles = check_links(target, base, inputs)
    unwind = exception(target, pack)
    results = dict(target_sha256=SHA, start=hex(ENTRY), end=hex(ENTRY+LENGTH), bytes=LENGTH,
                   previous_sha256=digest(base), prior_different_offsets=diff, prior_equal=LENGTH-len(diff),
                   equal=LENGTH, masks=[], fields=len(predicted), placed_sha256=digest(placed),
                   solver_sha256=digest(encode(log)), leave_one_out=dict(counts),
                   classifiers=profiles, historical=history, unwind=unwind)
    files = {"placed.bin": placed, "prediction.json": encode(log),
             "comparison.json": (json.dumps(results, indent=2)+"\n").encode()}
    if len(sys.argv) == 3 and sys.argv[1] == "--output":
        dest = Path(sys.argv[2])
        require(dest.resolve() != HERE.resolve(), "use separate output")
        dest.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (dest/name).write_bytes(content)
    else:
        require(len(sys.argv) == 1, "usage: verify38.py [--output WORKDIR]")
        for name, content in files.items():
            # JSON object ordering does not affect a numerical comparison.
            if name.endswith(".json"):
                same(json.loads(content), load(HERE/name))
            else:
                same(content, (HERE/name).read_bytes())
    print("controls: held and crossing reads, missing/split votes, extra and missing uses, switch mutations,")
    print("5436 flips, 83 wrong destinations, two shifts, truncation, GOT, class and caller changes,")
    print("14 site changes, every normalized CFA/CIE/LSDA byte and a physical LSDA shift rejected")
    print("PASS")


if __name__ == "__main__":
    main()
