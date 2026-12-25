"""Check all costed vector-to-row remarks, then resolve the actual final direct calls."""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

from check import HERE, read, require, sha


def names(folder, case):
    def original(kind):
        return next(re.findall("'([^']+)' (?:not )?inlined into '([^']+)'", line)[0]
                    for line in (folder/f"inline-{case}.log").read_text().splitlines() if kind in line)
    log_vec = original("Vec$LT$alloy_primitives..log..Log")[1]
    receipt_slice, vec_drop = original("): '_ZN4core3ptr71drop_in_place$LT$$u5b$node115_archive_block..wire..ReceiptWire")
    receipt = next(re.search("'([^']+)'", line)[1] for line in
                   (folder/f"inline-{case}.log").read_text().splitlines() if "ptr61drop_in_place" in line)
    return log_vec, receipt, receipt_slice, vec_drop


def parse(folder, case, lines):
    vec_log, receipt, _, vec_drop = names(folder, case)
    for line in lines:
        m = re.search(r"inline \((success|missed)\): '([^']+)' (?:not )?inlined into '([^']+)'.*"
                      r"\(cost=(-?\d+), threshold=(\d+)\)", line)
        if not m:
            continue
        result, callee, caller, cost, threshold = m.groups()
        def vector(symbol):
            return "ptr84drop_in_place$LT$alloc..vec..Vec$LT$node115_archive_block..wire..ReceiptWire" in symbol
        if callee == vec_log and caller == receipt:
            edge = "log glue into receipt"
        elif callee == vec_drop and vector(caller):
            edge = "receipt walker into vector"
        elif vector(callee) and "ptr479drop_in_place$LT$node115_archive_block..EvmArchiveBlock" in caller:
            edge = "vector into row"
        else:
            continue
        yield (edge, int(cost), int(threshold), result == "success"), (callee, caller), line


def endpoints(packet, case):
    root = packet["links"][0]
    edge, = [f for f in root["fields"] if f["offset"] == 0x4f9]
    start = int(edge["to"], 16)
    code = bytes.fromhex(edge["rejected_code"] if case == "250" else packet["links"][1]["code"])
    require(sha(code) == edge["linked_sha256"], "caller is from a different link")
    targets = {}
    for offset in ([0x38, 0x239] if case == "250" else [0x4e, 0x23f, 0x25d]):
        require(code[offset-1] == 0xe8, "expected direct call")
        targets[offset] = start+offset+4+int.from_bytes(code[offset:offset+4], "little", signed=True)
    return targets


def capture(work):
    folder = work/"evidence"
    result = {}
    for case in ("250", "251"):
        packet = read(folder, "links")[case]
        image = work/case/"probe"
        digest = sha(image.read_bytes())
        require(digest == packet["links"][0]["image_sha256"], "different inspection image")
        all_lines = (work/case/"build.log").read_text().splitlines()
        remarks = [line for _, _, line in parse(folder, case, all_lines)]
        targets = set(endpoints(packet, case).values())
        symbols = subprocess.check_output(["nm", "-n", "-S", image], text=True).splitlines()
        symbols = [line for line in symbols if re.match(r"[a-f0-9]{16} ", line) and int(line[:16], 16) in targets]
        result[case] = dict(image_sha256=digest, remarks=remarks, symbols=symbols)
    (folder/"decisions.json").write_text(json.dumps(result, indent=2)+"\n")
    return folder


def main(folder):
    reports = read(folder, "decisions")
    require(tuple(reports) == ("250", "251"), "both inliner cases")
    for case, data in reports.items():
        packet = read(folder, "links")[case]
        require(packet["links"][0]["image_sha256"] == data["image_sha256"], "wrong image")
        _, receipt, _, vec_drop = names(folder, case)
        parsed = list(parse(folder, case, data["remarks"]))
        n = int(case)
        low = case == "250"
        final = 345 if low else 235
        want = [("log glue into receipt", c, n, True) for c in (115, -14885 if low else -14645)]
        want += [("receipt walker into vector", 240 if low else 130, n, True)]
        want += [("vector into row", c, t, c < t) for c in (115, 150, final) for t in (45, n)]
        require(Counter(want) == Counter(row for row, _, _ in parsed), "prelink cost records")
        vec, = {names[1] for (edge, *_), names, _ in parsed if edge == "receipt walker into vector"}
        require({names[0] for (edge, *_), names, _ in parsed if edge == "vector into row"} == {vec},
                "vector identity")
        expected = {0x38: (vec_drop, 407), 0x239: (vec, 94)} if low else {
            0x4e: (receipt, 239), 0x23f: (vec, 192), 0x25d: (receipt, 239)}
        symbols = {}
        for line in data["symbols"]:
            addr, size, kind, name = line.split()
            require(kind == "t" and addr not in symbols, "ambiguous symbol")
            symbols[addr] = (name.split(".llvm.")[0], int(size, 16))
        calls = endpoints(packet, case)
        require({o: symbols[f"{a:016x}"] for o, a in calls.items()} == expected, "linked targets")
        print(case, "prelink costs", len(parsed), "linked pair calls", [(hex(o), hex(a), expected[o][1])
                                                                       for o, a in calls.items()])
    print("PASS")


if __name__ == "__main__":
    main(capture(Path(sys.argv[1])) if len(sys.argv) == 2 else HERE)
