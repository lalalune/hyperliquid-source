"""Static replay and negative controls for RE-009 #3910 archive-header receivers."""
import argparse
import json
from pathlib import Path

import linked as L
import byte_progress as bp
import contexts
from guards import Normal
import transfers
import visitors
from flow import require, sha


def pins():
    for source in (L.HERE / "INPUTS.sha256", L.FULL / "PINNED.sha256"):
        for line in source.read_text().splitlines():
            want, name = line.split("  ", 1)
            require(sha(Path(name).read_bytes()) == want, f"changed input {name}")


def blocked(test, reason):
    try:
        test()
    except ValueError as e:
        require(reason in str(e), f"unexpected control failure {e}")
        return str(e)
    raise ValueError(f"failed to reject {reason}")


def controls(b, compiled, blob, evidence):
    tests = {}
    def reject(name, reason, test):
        tests[name] = blocked(test, reason)

    reject("decrement changed to 0", "carry threshold", lambda: visitors.invariant(0))
    reject("over-capacity length", "invalid vector", lambda: visitors.table(2, 2, 1))
    reject("duplicate branch inverted", "wrong branch",
           lambda: Normal(b, L.READER).branch(0x80C, "je", 0x2970))
    reject("sequence suffix shifted", "vs", lambda: Normal(b, L.READER).copy(0x150C, 0x350, 0x18C8, 0x640))
    reject("header success without alternate branch", "bypasses",
           lambda: Normal(b, L.HEADER).cut(0x2365, 0x2216))
    reject("installation included in stable interval", "overlaps frame word",
           lambda: Normal(b, L.HEADER).stable(0xCAA, 0x27A7, 0xD60, 32))
    x = json.loads(compiled)
    bad = bytearray(blob)
    bad[0] ^= 1
    x["sha256"] = sha(bad)
    x["functions"][0]["sha256"] = sha(bad[:x["functions"][0]["size"]])
    reject("reader opcode with fresh local hashes", "same reader", lambda: L.replay(b, L.dumps(x), bad))
    x = json.loads(compiled)
    slots = dict(x["relative"])
    addresses = [int(r[5], 0) for r in evidence["slots"] if r[7].endswith("_drop")]
    slots[addresses[0]] = slots[addresses[-1]]
    x["relative"] = sorted(slots.items())
    reject("static points to even drop", "method or pointer", lambda: L.replay(b, L.dumps(x), blob))
    for t in L.TABLES:
        body = b.read(".data.rel.ro", t, 40)
        fields = [dict(offset=k, kind=8, addend=b.rela[t+k][1]) for k in range(0, 40, 8)]
        reject(hex(t) + " pure RELATIVE registration", "No comparable non-relocation data bytes",
               lambda: bp.compare_data(bytes(40), body, fields, b.rela, t))
    vectors = [(0, 1, 0, L.STATIC), (1, 2, 1, L.EVEN), (1, 3, 1, L.ODD), (1, 2, 8, L.SPARE)]
    for length, ptr, cap, expected in vectors:
        require(visitors.table(length, ptr, cap) == expected, "selector case")
    for n in (1, 2, 7, 8, 9, 65535, 65536, 0x80000000, 0xFFFFFFFF):
        for j in sorted({0, n//2, n-1}):
            ebp = n-j-1
            carry = ebp + 0xFFFFFFFF > 0xFFFFFFFF
            require(j < n and carry == (j+1 < n) and j+1 <= n, "array endpoint")
    return dict(refused=tests, selector_cases=vectors)


def tsv(head, rows):
    return ("\t".join(head.split()) + "\n" + "".join("\t".join(map(str, r))+"\n" for r in rows)).encode()


def collect(binary, compiled, blob):
    graphs = {}
    def graph(addr):
        if addr not in graphs:
            graphs[addr] = Normal(binary, addr)
        return graphs[addr]

    linked = L.replay(binary, compiled, blob)
    producers = visitors.dispatch(graph)
    for check in (transfers.header, transfers.sealed, transfers.block, transfers.wrapped,
                  transfers.admit, transfers.borrowed_hash, contexts.spare, contexts.json_path):
        check(graph)
    outer = transfers.outer(graph)
    prior = json.loads((L.INDIRECT / "records.json").read_text())
    prev = {r["pc"]: r["evidence"] for r in prior["sites"] if r["mechanism"] == "bytes_archive_header_drop"}
    require(prev == outer["receivers"] and prior["target_sha256"] == L.f.u.SHA256, "site drift")
    integrated = L.BASE / "RE-009-i3910-storage-integration" / "slots.tsv"
    slots = {int(line.split("\t")[3], 0): int(line.split("\t")[5], 0)
             for line in integrated.read_text().splitlines()[1:] if line.split("\t")[4] == "8"}
    require(slots[0x648C7F0] == 0x44E5D40 and not set(slots).intersection(
        int(r[1], 0) for r in linked["slots"]), "prior integration table evidence")
    callers = contexts.census(graph)
    siblings = contexts.siblings(binary)
    tests = controls(binary, compiled, blob, linked)
    fdes = [g.metadata() for a, g in sorted(graphs.items())]
    total = dict(checked_fdes=len(fdes), normal_instructions=sum(x["ordinary"] for x in fdes),
                 paired_fdes=len(linked["matched"]), paired_bytes=sum(x["size"] for x in linked["matched"]),
                 masked_fields=sum(len(x["fields"]) for x in linked["matched"]),
                 different_fdes=len(linked["different"]), slots=len(linked["slots"]),
                 methods=len({row[3] for row in linked["slots"]}), admission_calls=len(callers),
                 rejected_controls=len(tests["refused"]))
    require((total["paired_fdes"], total["paired_bytes"], total["masked_fields"], total["methods"])
            == (29, 52139, 838, 19), "paired extent drift")
    bound = [hex(t) for t in (L.STATIC, L.ODD, L.EVEN)]
    selectors = {hex(t): producers["tables"][hex(t)]["drop"] for t in L.TABLES}
    results = []
    for pc in sorted(prev):
        dead = pc == hex(L.READER + 0xE63)
        cases = [] if dead else bound
        results.append([pc, prev[pc]["stack"], "excluded" if dead else "conditional",
                        ",".join(cases) or "-", ",".join(selectors[t] for t in cases) or "-",
                        "admission-JSON-conditional" if pc == hex(L.ADMIT+0x22A) else "-"])
    record = dict(target_sha256=L.f.u.SHA256, elf_sha256=L.ELF_SHA, totals=total, tables=selectors,
                  producers=producers, reader=outer, alternate_contexts=siblings, checks=fdes, tests=tests)
    return {
        "records.json": L.dumps(record), "link.json": L.dumps(linked),
        "slots.tsv": tsv("table slot kind target native_table native_slot native_target method", linked["slots"]),
        "sites.tsv": tsv("pc frame ordinary_reader tables drops wider_path", results),
        "callers.tsv": tsv("owner offset pc producer class", callers),
    }, total


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--elf", type=Path, help="Re-extract and verify the full previously compiled native ELF")
    parser.add_argument("--write", action="store_true", help="Refresh derived records only")
    args = parser.parse_args()
    pins()
    print("Target", L.f.u.SHA256)
    metadata, blob = [(L.HERE/name).read_bytes() for name in ("capture.json", "compiled.bin")]
    if args.elf:
        require(L.capture(args.elf) == (metadata, blob), "full ELF extraction differs")
        print("Re-extracted native ELF", L.ELF_SHA)
    generated, total = collect(L.target(), metadata, blob)
    for name, data in generated.items():
        path = L.HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"comparison mismatch in {name}")
        print(sha(data), name)
    print(json.dumps(total, sort_keys=True))
    print("PASS ordinary receiver paths, link, counterexample, and rejection controls")


if __name__ == "__main__":
    main()
