"""Static checks of both candidate links. No acceptance score combines profiles."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import capstone
from extract import BODY, P, reader, require, sha

HERE = Path(__file__).resolve().parent
A, PAIR = reader.ARCHIVE, reader.PAIR
SCANS = {"cold46": "cf52c92e2726eb131a5653d0b8c43ae86815d77beef64c6d446356df9fa8f8c5",
         "key3": "4b912aa21dc1addcd2fa0a39213557a06f260f9fe4ff6a255a1e5de58f9563ba"}


def get(row, off):
    value, = [f for f in row["fields"] if f["offset"] == off]
    return value


def previous():
    return reader.read(P, "links")["251"]


def check_body(t, row, link):
    """Here no prior placement is used. Compare the three bodies outside the object's RELA fields."""
    require(row["bytes"] == 446 and len(row["fields"]) == 13, "block extent")
    ref = "6b0fd56eee739778ec141e2e81bea920b9a9b96210728485ae34598d9d8a63a8"
    fields = [f["offset"] for f in row["fields"]]
    code = bytes.fromhex(link["code"])
    raw = bytes.fromhex(link["object"])
    require(sha(raw) == ref == row["sha256"], "block object")
    require(reader.scan.mask(code, fields) == raw == reader.scan.mask(t.read(BODY, 446), fields), "block bytes")
    require(link["frame"] == reader.base.frame(t, BODY), "block frame")
    start = int(link["start"], 16)
    for f, l in zip(row["fields"], link["fields"], strict=True):
        at = f["offset"]
        dest = reader.scan.operand(start, code, at, f["delta"])
        require(at == l["offset"] and hex(dest) == l["operand_target"], "block operand")
        if f["kind"] == 4 and "function" in f["compiled"]:
            require(l["to"] == hex(dest), "block direct destination")
        if "undefined" in f["compiled"] and not f["to"].startswith("0x"):
            require(f["to"] == f["compiled"]["undefined"] == l["to"], "import")
        if f["class"] not in reader.refs.SAME:
            require(f["to"] == "0x23001a0" and f["compiled"]["size"] == 1056, "transaction extent")
            raw = bytes.fromhex(l["rejected_code"])
            require(len(raw) == 1056 and sha(reader.scan.mask(raw, f["compiled"]["fields"])) ==
                    f["compiled"]["sha256"], "transaction image")
    require(t.elf.fdes[0x23001a0]["end"] - 0x23001a0 == 330, "transaction target")
    require(get(link, 0x31)["to"] == get(link, 0x161)["to"], "transaction destinations")


def branch(blob, size):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(blob, 0)}
    require(len(blob) == size and ops[0x188][0] == "call", "header cleanup")
    if size == 429:
        require(ops[0x18d] == ("add", "rbx, 0x30") and ops[0x194][0] == "call", "outlined option")
    else:
        require(ops[0x18d] == ("mov", "rax, qword ptr [rbx + 0x30]"), "withdrawals vector capacity")
        if size == 446:
            require(ops[0x191] == ("test", "rax, rax") and ops[0x194] == ("jle", "0x1aa"), "signed check")
        else:
            require(size == 451 and ops[0x194] == ("neg", "rcx") and ops[0x197] == ("jo", "0x1af") and
                    ops[0x199] == ("jae", "0x1af"), "separate tests")


def evaluate(t, old, predicted, name, packet, log=True):
    rows, links = packet["rows"], packet["links"]
    matched = name == "key3"
    require(packet["source"] == SCANS[name] and packet["objects"] > 0, "source identity")
    expected = [A, PAIR] + ([BODY] if matched else [])
    misses = [[0x4c5], [0x2b, 0x233]] if not matched else [[0x87, 0x9d, 0xaa, 0x4c5], [], [0x31, 0x161]]
    for i, (addr, row, link, dissent) in enumerate(zip(expected, rows, links, misses, strict=True)):
        require(row["harness"] == HERE.name+"/"+name and row["start"] == hex(addr), "caller identity")
        require(link["image_sha256"] == links[0]["image_sha256"], "mixed images")
        reader.verify.check(t, row)
        reader.object_fields(t, row, link)
        if i < 2:
            before = old["rows"][i]
            require(row["symbol"] == before["symbol"], "compiler name")
            # Inspect the key3 scan separately. Its regressions must fail the earlier acceptance rule.
            previous_row = row if matched and not i else before
            reader.scan.check_one(t, row, link, previous_row, predicted[addr])
            changes = [a["offset"] for a, b in zip(row["fields"], before["fields"], strict=True) if a != b]
            wanted = [0x2b, 0x233] if i else ([0x87, 0x9d, 0xaa] if matched else [])
            require(changes == wanted, "unexpected field changes")
        else:
            check_body(t, row, link)
        require([f["offset"] for f in row["fields"] if f["class"] not in reader.refs.SAME] == dissent,
                "wrong dissent")
        if log:
            print(name, row["start"], link["start"], reader.verify.summary([row]), "unwind", link["frame"]["sites"])
    for i, offsets in enumerate(([0x4f9], [0x2b, 0x233])):
        for off in offsets:
            source, reference = get(links[i], off), get(rows[i], off)
            require(reference["kind"] == 4 and reference["delta"] == 0 and
                    bytes.fromhex(links[i]["code"])[off-1] == 0xe8, "expected rel32")
            require(reference["to"] == hex(PAIR if not i else BODY), "node edge")
            if i+1 < len(links):
                next_link = links[i+1]
                require(source["to"] == next_link["start"] and source["linked_sha256"] ==
                        sha(bytes.fromhex(next_link["code"])), "live destination")
                require(reference["compiled"]["sha256"] == rows[i+1]["sha256"], "object destination")
    f, g = (get(links[1], off) for off in (0x2b, 0x233))
    require(f["to"] == g["to"] and f["linked_sha256"] == g["linked_sha256"], "body identity")
    projection = get(links[0], 0x4c5)["differences"]
    require(len(projection) == 119 and projection[0] == 0x134, "projection dissent")
    if matched:
        require(links[1]["map_member"] == links[2]["map_member"] and
                links[1]["et_rel"]["sha256"] == links[2]["et_rel"]["sha256"], "same codegen unit")
        branch(bytes.fromhex(links[2]["code"]), 446)
        for at, length, pos in [(0x87, 244, 0x96), (0x9d, 244, 0x96), (0xaa, 227, 0xb1)]:
            raw = bytes.fromhex(get(links[0], at)["rejected_code"])
            require(len(raw) == length and raw[pos:pos+3] == bytes.fromhex("4889d8"), "key return")
    else:
        branch(bytes.fromhex(f["rejected_code"]), 451)


def older_option(old):
    metadata = reader.read(HERE, "option")
    helper = get(old["links"][1], 0x2b)
    src = int(helper["to"], 16)
    raw = bytes.fromhex(helper["rejected_code"])
    require(metadata["image"] == old["links"][1]["image_sha256"] and metadata["start"] == hex(src),
            "older image")
    require(metadata["option"] == hex(reader.scan.operand(src, raw, 0x195, 0)), "older optional field")
    require("Option$LT$alloy_eips..eip4895..Withdrawals" in metadata["name"] and
            metadata["free"] == "_rjem_sdallocx", "optional withdrawals")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = bytes.fromhex(metadata["code"])
    require(len(code) == 34 and [i.mnemonic for i in md.disasm(code, 0)] ==
            ["mov", "mov", "neg", "jo", "jae", "mov", "shl", "lea", "xor", "jmp", "ret"], "option helper")
    # Capacity is nonnegative on Some. The i64::MIN niche denotes None.
    absent = -(1 << 63)
    values = (absent, 0, 1, 2, 3, ((1 << 63)-1)//48)
    require(all((v <= 0) == (v in (0, absent)) for v in values), "valid branch comparisons")
    require((absent <= 0) != (absent == 0) and (-1 <= 0) != (-1 in (0, absent)), "invalid generalization")
    print("older", metadata["option"], "34 bytes, six valid capacity cases and two boundary controls")


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    t = reader.refs.Target()
    require(sha(t.elf.data) == reader.TARGET, "node digest")
    print("node #115", reader.TARGET)
    old, (predictions, _) = previous(), reader.predictions()
    older_option(old)
    branch(t.read(BODY, 446), 446)
    branch(bytes.fromhex(get(old["links"][1], 0x2b)["rejected_code"]), 429)
    packets = reader.read(path, "links")
    require(tuple(packets) == ("cold46", "key3"), "two different builds")
    for name, data in packets.items():
        print(name, data["links"][0]["image_sha256"], data["objects"], "inputs")
        evaluate(t, old, predictions, name, data)

    def must_fail(test):
        try:
            test()
        except (AssertionError, ValueError):
            return
        raise ValueError("negative control accepted")

    key = packets["key3"]
    must_fail(lambda: reader.scan.check_one(t, key["rows"][0], key["links"][0],
                                           old["rows"][0], predictions[A]))
    print("rejected key3 as replacement for scan-pair")
    count = 0
    for i, row in enumerate(key["rows"]):
        for f in row["fields"]:
            bad = deepcopy(key)
            raw = bytearray.fromhex(bad["links"][i]["code"])
            raw[f["offset"]] ^= 1
            bad["links"][i]["code"] = raw.hex()
            must_fail(lambda: evaluate(t, old, predictions, "key3", bad, False))
            count += 1
        bad = deepcopy(key)
        bad["links"][i]["unwind"]["lsda"] = ""
        must_fail(lambda: evaluate(t, old, predictions, "key3", bad, False))
    bad = deepcopy(key)
    bad["links"][0] = packets["cold46"]["links"][0]
    must_fail(lambda: evaluate(t, old, predictions, "key3", bad, False))
    require(count == 78, "mutation count")
    print("rejected", count, "altered linked operands, three exception tables and a foreign caller")
    print("PASS")


if __name__ == "__main__":
    main()
