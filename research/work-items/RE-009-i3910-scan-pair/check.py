"""Replay the unmodified archive scanner and its real post-link cleanup edge against #115."""
from collections import Counter
import copy
import gzip
import json
from pathlib import Path
import re
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
PRIOR = WORK/"RE-009-i3910-scan-reference"
sys.path.insert(0, str(PRIOR))
import replay as scan

base, refs, verify = scan.base, scan.refs, scan.verify
sha, require = scan.sha, scan.require
ARCHIVE, PAIR = 0x2698000, 0x26b51d0
CASES = ("stock", "250", "251", "lean")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def read(folder, name):
    return json.loads((folder/(name+".json")).read_bytes())


def unwind(f):
    return dict(size=f["range"], cie=f["cie"].hex(), cfa=f["cfa"].hex(), lsda=f["lsda"].hex(),
                sites=[list(site) for site in f["sites"]], personality=f["personality"], types=list(f["types"]))


def remark(line):
    """Preserve successful and refused main and cold sites for the same two types."""
    cost = re.search(r"\(cost=(-?\d+), threshold=(\d+)\)", line)
    if not cost or " inlined into " not in line:
        return
    a, b = line.split(" inlined into ")
    if "alloc..vec..Vec" in a and "4drop17h" in a and "Vec$LT$alloy_primitives..log..Log" in b:
        name = "log vector"
    elif "ptr61drop_in_place" in a and "..ReceiptWire" in a and "ptr71drop_in_place" in b:
        name = "receipt"
    elif "ptr71drop_in_place" in a and "..ReceiptWire" in a and "4drop17h" in b:
        name = "slice"
    else:
        return
    return name, "inline (success)" in a, int(cost[1]), int(cost[2])


def check_remarks(where, prefix=''):
    for n, inline, size, discount in ((250, False, 115, -14775), (251, True, 355, -14885)):
        records = (where/f"{prefix}inline-{n}.log").read_text(encoding="utf-8").splitlines()
        want = [("log vector", inline, 250, n), ("receipt", not inline, size, n),
                ("receipt", False, size, 45), ("slice", True, discount, n)]
        require(Counter(map(remark, records)) == Counter(want), "inliner record")
        print("prelink", n, "log-vector inlined", inline, "receipt cost", size, "cold limit", 45)


def predictions():
    hex_file = (WORK/"RE-009-i3910-archive-scan-match/placed.hex").read_bytes()
    archive = bytes.fromhex(hex_file.decode())
    require(sha(hex_file) == "1535b9867a0980db81bb6e88d05ecba9b0136689202e95c37938282702807e90", "scan prediction")
    placement = WORK/"RE-009-i3910-row-link"
    pair, = [r for r in read(placement, "records")["records"] if r["start"] == PAIR]
    off = pair["source_offset"]
    code = (placement/"placed.bin").read_bytes()[off:off+pair["size"]]
    require(len(code) == 696 and sha(code) == pair["placed_sha256"] ==
            "6a7e6842d06451ba5eb2fd994dd0e427139d22bef279c9e20e0555b12619b883", "pair prediction")
    return {ARCHIVE: archive, PAIR: code}, pair


def object_fields(t, row, link):
    start = int(row["start"], 16)
    obj = link["et_rel"]
    require(row["symbol"] in map(refs.plain, obj["names"]), "object identity")
    require(obj["bytes"] == link["object"], "ELF object slice")
    expected = unwind(t.elf.frame(start))
    require(link["unwind"] == expected, "linked frame, CIE or LSDA")
    # An object file can align its final FDE to eight bytes with four DW_CFA_nop.
    if obj["frame"] != expected:
        def trimmed(f):
            return dict(f, cfa=refs.uc.trimmed(bytes.fromhex(f["cfa"])).hex())
        require(trimmed(obj["frame"]) == trimmed(expected), "compiler frame, CIE or LSDA")
        print("object-only FDE end padding", row["start"])
    for f, rel, detail in zip(row["fields"], obj["relas"], link["fields"], strict=True):
        require(rel[:3] == [f["offset"], f["kind"], f["delta"]-4], "ELF RELA")
        compiled = f["compiled"]
        name = compiled.get("function", compiled.get("undefined"))
        if name is not None:
            require(refs.plain(rel[3].removeprefix(".text.")) == name, "compiler symbol")
        if "function" in compiled:
            require(detail["masked_sha256"] == compiled["sha256"], "compiled referent hash")
            if "rejected_code" in detail:
                require(sha(bytes.fromhex(detail["rejected_code"])) == detail["linked_sha256"], "rejected hash")


def pair_site(start, code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = {i.address-start: i for i in md.disasm(code, start)}
    for offset, what, value in [(0x38c, "mov", "edx, 0x3d8"), (0x391, "lea", "rdi, [rsp + 0x120]"),
                                (0x3a7, "mov", "qword ptr [rsp + 0x110], r15"),
                                (0x3af, "mov", "qword ptr [rsp + 0x118], r13"),
                                (0x3c3, "lea", "rdi, [rsp + 0x28]"),
                                (0x4f0, "lea", "rdi, [rsp + 0x110]")]:
        require(offset in body and (body[offset].mnemonic, body[offset].op_str) == (what, value), "pair slot")
    require(body[0x3c8].mnemonic == "call" and body[0x3c8].size == 6, "growth call")
    require(body[0x4f8].mnemonic == "call" and body[0x4f8].size == 5, "cleanup call")


def inspect(t, old, prediction, prior_pair, case, packet, quiet=False):
    positive = case in ("251", "lean")
    rows, links = packet["rows"], packet["links"]
    require(len(rows) == len(links) == (2 if positive else 1), "package")
    root = rows[0]
    require(root["symbol"] == old["symbol"] and root["start"] == hex(ARCHIVE), "wrong scan")
    for row, link in zip(rows, links, strict=True):
        addr = int(row["start"], 16)
        require(row["harness"] == HERE.name+"/"+case, "crossed profiles")
        require(link["image_sha256"] == links[0]["image_sha256"], "crossed ELF")
        raw, live = scan.check_one(t, row, link, old if addr == ARCHIVE else row, prediction[addr])
        object_fields(t, row, link)
        if not quiet:
            print(case, row["start"], "object equal", raw, "linked equal", live, "of", row["bytes"],
                  "matched sites", link["frame"]["sites"])
    earlier, = scan.portable([old])
    changes = [f["offset"] for f, g in zip(root["fields"], earlier["fields"], strict=True) if f != g]
    require(changes == ([0x4f9] if positive else []), "unexpected change to compiler reference")
    fields = {f["offset"]: f for f in root["fields"]}
    details = {f["offset"]: f for f in links[0]["fields"]}
    bad = [o for o, f in fields.items() if f["class"] not in refs.SAME]
    require(len(fields) == 41 and bad == ([0x4c5] if positive else [0x4c5, 0x4f9]), "verdict")
    projection = details[0x4c5]["differences"]
    require(len(projection) == 119 and projection[0] == 0x134, "projection dissent")
    f, callee = fields[0x4f9], details[0x4f9]
    require((f["to"], f["kind"], f["delta"]) == (hex(PAIR), 4, 0), "pair call")
    require(bytes.fromhex(links[0]["code"])[0x4f8] == 0xe8, "cleanup opcode")
    require([963, 11, 1261, 0] in links[0]["unwind"]["sites"], "growth landing pad")
    if not quiet:
        pair_site(int(links[0]["start"], 16), bytes.fromhex(links[0]["code"]))
    if not positive:
        require(f["compiled"]["size"] == 620 and
                f["compiled"]["sha256"] == "a4daf3f8f09834cfc67642335879db42487d4108085d374f1175d76f31a33adf",
                "negative control")
        return
    row, link = rows[1], links[1]
    require(row["start"] == hex(PAIR) and row["bytes"] == 696 and callee["to"] == link["start"],
            "real cleanup destination")
    require(callee["linked_sha256"] == sha(bytes.fromhex(link["code"])) and
            f["compiled"]["sha256"] == row["sha256"] == prior_pair["raw_sha256"], "cleanup identity")
    require(f["compiled"]["function"] == row["symbol"] and f["compiled"]["fields"] ==
            [r["offset"] for r in row["fields"]], "compiler cleanup fields")
    require(len(row["fields"]) == len(prior_pair["fields"]) == 24, "pair count")
    for field, placed in zip(row["fields"], prior_pair["fields"], strict=True):
        require((field["offset"], field["kind"], field["delta"]-4) ==
                (placed["offset"], placed["type"], placed["addend"]), "pair relocation placement")
    misses = [(f["offset"], f["to"], f["compiled"]["size"]) for f in row["fields"] if f["class"] not in refs.SAME]
    require(misses == [(0x2b, "0x26ac2d0", 429), (0x233, "0x26ac2d0", 429)], "pair dissent")
    receipts = [f for f in row["fields"] if f["to"] == "0x2310540"]
    require([(f["offset"], f["class"], f["compiled"]["size"]) for f in receipts] ==
            [(0x4e, "code", 239), (0x25d, "code", 239)], "receipt cleanup")
    if not quiet:
        print(case, links[0]["start"], "+0x4f9 reaches", link["start"], "pair", verify.summary([row]))


def controls(t, old, prediction, prior_pair, packet):
    counts = Counter()
    def reject(label, corrupt, proposed=prediction):
        try:
            inspect(t, old, proposed, prior_pair, "251", corrupt, quiet=True)
        except (AssertionError, ValueError):
            counts[label] += 1
            return
        raise ValueError(f"accepted {label}")

    def flip(data, pos):
        return data[:pos]+bytes([data[pos]^1])+data[pos+1:]

    for i, r in enumerate(packet["rows"]):
        a = int(r["start"], 16)
        for f in r["fields"]:
            corrupted = copy.deepcopy(packet)
            link = corrupted["links"][i]
            link["code"] = flip(bytes.fromhex(link["code"]), f["offset"]).hex()
            reject("linked operand", corrupted)
            reject("predicted operand", packet, {**prediction, a: flip(prediction[a], f["offset"])})
        for key in ("cie", "cfa", "lsda"):
            corrupted = copy.deepcopy(packet)
            corrupted["links"][i]["unwind"][key] = ""
            reject(key, corrupted)
        bad = copy.deepcopy(packet)
        bad["links"][i]["et_rel"]["relas"][0][2] += 1
        reject("object addend", bad)
    for label, key, replacement in (("bad destination", "to", "0x26b51e0"),
                                    ("lost classification", "class", "other")):
        bad = copy.deepcopy(packet)
        next(f for f in bad["rows"][0]["fields"] if f["offset"] == 0x4f9)[key] = replacement
        reject(label, bad)
    bad = copy.deepcopy(packet)
    next(f for f in bad["rows"][0]["fields"] if f["offset"] == 0x4c5)["class"] = "code"
    reject("projection overclaim", bad)
    bad = copy.deepcopy(packet)
    bad["links"][1]["image_sha256"] = "f"*64
    reject("foreign link", bad)
    bad = copy.deepcopy(packet)
    bad["rows"][0]["fields"].pop()
    reject("dropped field", bad)
    bad = copy.deepcopy(packet)
    bad["links"][0]["unwind"]["sites"][6][2] += 1
    reject("landing pad", bad)
    print("rejected", sum(counts.values()), dict(counts))


def history(t, old, prediction, prior_pair, root):
    """Recheck each earlier build on its own, without substituting a field across versions."""
    def inputs(name):
        return {line[66:]: line[:64] for line in (HERE/name).read_text(encoding="utf-8").splitlines()}

    current = inputs("inputs.sha256")
    kv = "src/node115-db/rocksdb-checkpoint/kv.rs"
    first = {kv, "src/node115-db/Cargo.toml", "src/node115-db/src/owned_db_home.rs",
             "src/node115-db/src/owned_db_home/directory.rs", "src/node115-db/src/db_home/publish.rs",
             "src/node115-db/src/db_home/restore.rs"}
    for label, changes in [("historical", first), ("interim", {kv})]:
        recorded = inputs(label+".sha256")
        require(set(recorded) == set(current) and
                {k for k in recorded if recorded[k] != current[k]} == changes, "input changes")
        packets = json.loads(gzip.decompress((HERE/(label+"-links.json.gz")).read_bytes()))
        require(tuple(packets) == CASES, "earlier builds")
        check_remarks(HERE, label+"-")
        for case, packet in packets.items():
            inspect(t, old, prediction, prior_pair, case, packet, quiet=True)
        require(root == packets["251"]["rows"][0], "earlier caller differs")
        print(label, "changed input pins", len(changes), "all four caller records checked",
              "ELF", packets["251"]["links"][0]["image_sha256"])


def main():
    where = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    t = refs.Target()
    require(sha(t.elf.data) == TARGET, "wrong node")
    print("node #115", TARGET)
    prediction, prior_pair = predictions()
    pair_site(ARCHIVE, t.read(ARCHIVE, 1484))
    old, = [r for r in read(PRIOR, "records") if r["start"] == hex(ARCHIVE)]
    verify.check(t, old)
    print("earlier", verify.summary([old]))
    check_remarks(where)
    packages = read(where, "links")
    require(tuple(packages) == CASES, "missing case")
    root, = read(where, "records")
    require(root == packages["251"]["rows"][0], "selected record")
    for name, packet in packages.items():
        inspect(t, old, prediction, prior_pair, name, packet)
    for a, b in [("250", "stock"), ("251", "lean")]:
        first, second = packages[a], packages[b]
        require([dict(r, harness=None) for r in first["rows"]] ==
                [dict(r, harness=None) for r in second["rows"]], "repeat rows changed")
        print(a, b, "equal whole inspection ELF",
              first["links"][0]["image_sha256"] == second["links"][0]["image_sha256"])
    require(packages["251"]["links"] == packages["lean"]["links"], "trace flag changed the positive link")
    print("selected", verify.summary([root]))
    print("projection 119 differences outside relocations from +0x134, pair 22/24, BlockBody 429 vs 446")
    controls(t, old, prediction, prior_pair, packages["251"])
    if where.resolve() != HERE:
        require(read(HERE, "records") == [root], "fresh selected row")
        print("fresh selected row agrees")
    else:
        history(t, old, prediction, prior_pair, root)
    print("PASS")


if __name__ == "__main__":
    main()
