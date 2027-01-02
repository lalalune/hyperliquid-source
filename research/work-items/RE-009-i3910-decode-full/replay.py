"""Replay the complete linked archive reader and its formerly disputed references."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LAST = Path("research/work-items/RE-009-i3910-decode-followup")
sys.path.insert(0, str(LAST))
import replay as previous  # noqa: E402

prior = previous.prior
require = prior.require
VISITOR = "0x183e710"


def history(target, rows):
    """Require every previously successful field, including in the 11 children."""
    latest = {row["start"]: row for row in rows}
    require(len(latest) == len(rows) == 13, "missing or ambiguous child")
    changes = ["start\tbytes\tfields\tbefore\tcurrent\tgained_offsets\tremaining_offsets"]
    old = {row["start"]: row for row in previous.read(LAST / "records.json")}
    require(set(latest) == set(old) | {VISITOR}, "child inventory")
    for row in rows:
        address = row["start"]
        before = old.get(address)
        gain = []
        if before:
            prior.verify.check(target, before)
            require(before["sha256"] == row["sha256"], "prior code changed")
            for a, b in zip(before["fields"], row["fields"], strict=True):
                require(previous.key(a) == previous.key(b), "field identity")
                if a["class"] in prior.SAME:
                    require(a["class"] == b["class"], "lost successful field")
                elif b["class"] in prior.SAME:
                    gain.append(hex(b["offset"]))
        unresolved = [hex(f["offset"]) for f in row["fields"] if f["class"] not in prior.SAME]
        changes.append("\t".join(map(str, [address, row["bytes"], len(row["fields"]),
            prior.score(before) if before else "-", prior.score(row),
            ",".join(gain) if before else "new", ",".join(unresolved) or "-"])))
    require(prior.score(old[hex(prior.A)]) == 171, "wrong parent baseline")
    require(sum(map(prior.score, old.values())) == 171 + 85, "wrong child baseline")
    require(sum(map(prior.score, rows[1:])) == 141 and sum(len(r["fields"]) for r in rows[1:]) == 154,
            "children changed")
    print("PASS all 171 parent and 85 child successes preserved, children now 141/154")
    return "\n".join(changes) + "\n"


def check_visitor(raw, meta, main, rows, built):
    field, = (f for f in main["fields"] if f["offset"] == 0x670)
    rel, = (r for r in meta["relocations"] if r["offset"] == field["offset"])
    child, = (r for r in rows if r["start"] == VISITOR)
    require(field["to"] == VISITOR and field["class"] == "code", "wrong visitor")
    require(field["compiled"]["function"] == child["symbol"] and field["compiled"]["sha256"] == child["sha256"],
            "visitor is not the actual callee")
    at = field["offset"]
    va = int(meta["start"], 16) + at + 4 + int.from_bytes(raw[at:at+4], "little", signed=True)
    require(raw[at-1] == 0xe8 and rel["kind"] == 4, "wrong call encoding")
    if built:
        elf = previous.uc.Image((built / "decode-reference").read_bytes())
        body = elf.body(va, child["bytes"])
    else:
        body = (HERE / "visitor.bin").read_bytes()
    require(len(body) == child["bytes"] == 1983 and prior.digest(body) == rel["linked_function_sha256"],
            "wrong linked visitor")
    require(prior.masked_hash(body, child["fields"]) == child["sha256"], "visitor body")
    require(prior.score(child) == len(child["fields"]) == 47, "visitor references")
    print(f"PASS call +0x670 resolves directly to {va:#x}, visitor 1983 B, 47/47 fields")
    return body


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    cli.add_argument("--built", type=Path)
    cli.add_argument("--write", action="store_true")
    args = cli.parse_args()
    require(args.built or not args.write, "recording requires a fresh build")
    target = prior.refs.Target()
    require(prior.digest(target.elf.data) == prior.SHA, "node #115 digest")
    first = prior.root(previous.read(previous.BASELINE / "records.json"))
    second = prior.root(previous.read(previous.PREVIOUS / "records.json"))
    for row, wanted in [(first, 145), (second, 163)]:
        prior.verify.check(target, row)
        require(prior.score(row) == wanted, "wrong historical reader")
    if args.built:
        rows = prior.build_rows(args.built, target, first)
        for row in rows:
            row["harness"] = HERE.name
        meta, body, raw = prior.linked(args.built, prior.root(rows))
    else:
        rows = previous.read(HERE / "records.json")
        meta = previous.read(HERE / "link.json")
        body = (HERE / "object.bin").read_bytes()
        raw = (HERE / "linked.bin").read_bytes()
    main_row = prior.root(rows)
    for row in rows:
        prior.verify.check(target, row)
    require(main_row == rows[0] and len(main_row["fields"]) == prior.score(main_row) == 172, "incomplete reader")
    require(body == (LAST / "object.bin").read_bytes(), "different parent instructions")
    prior.check_link(meta, body, raw, main_row)
    print("PASS node #115", prior.SHA)
    print("PASS", prior.verify.summary([main_row]))
    print("PASS actual ELF", meta["elf_sha256"], "linked reader", meta["function_sha256"])
    changes = history(target, rows)
    disputed = prior.discrepancies(target, first, rows)
    previous.compare(target, second, rows)
    visitor = check_visitor(raw, meta, main_row, rows, args.built)
    unwind = (previous.extract_unwind(args.built, meta, main_row) if args.built
              else previous.read(HERE / "unwind.json"))
    previous.check_unwind(unwind, meta, target.elf.frame(prior.A))
    print("PASS object and linked reader unwind and four damaged controls")
    previous.controls(target, main_row, meta, body, raw)
    results = {"object.bin": body, "linked.bin": raw, "visitor.bin": visitor,
               "changes.tsv": changes.encode(), "history.tsv": disputed.encode()}
    for key, data in [("records.json", rows), ("link.json", meta), ("unwind.json", unwind)]:
        results[key] = (json.dumps(data, indent=2) + "\n").encode()
    if args.write:
        for name, data in results.items():
            (HERE / name).write_bytes(data)
    for name, data in results.items():
        require((HERE / name).read_bytes() == data, f"changed record {name}")


if __name__ == "__main__":
    main()
