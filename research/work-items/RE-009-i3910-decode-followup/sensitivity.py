"""Replay a codegen-unit control using the original comparator and one linked Linux ELF."""
import csv
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from replay import HERE, PREVIOUS, prior, read, require, key  # noqa: E402


def check(release, record, target, before):
    hits = prior.refs.windows(release / "deps", target, [prior.A], prior.refs.placer.library())
    row = prior.root(hits)
    row.pop("body")
    prior.verify.check(target, row)
    link, body, raw = prior.linked(release, row)
    prior.check_link(link, body, raw, row)
    require(row["sha256"] == record["reader_sha256"] == before["sha256"], "reader")
    require(row["bytes"] == int(record["reader_B"]), "extent")
    visit = next(f["compiled"] for f in row["fields"] if f["offset"] == 0x670)
    require(visit["size"] == int(record["visitor_B"]) and visit["sha256"] == record["visitor_sha256"],
            "visitor")
    require(prior.score(row) == int(record["direct_same"]), "direct score")
    changed = {"gains": [], "losses": []}
    for a, b in zip(before["fields"], row["fields"], strict=True):
        require(key(a) == key(b), "field identity")
        if (a["class"] in prior.SAME) != (b["class"] in prior.SAME):
            changed["gains" if b["class"] in prior.SAME else "losses"].append(hex(a["offset"]))
    for name, offsets in changed.items():
        require((",".join(offsets) or "-") == record[name], name)
    print(f'{record["trial"]} {link["elf_sha256"]} visitor {visit["size"]} B, matched {prior.score(row)}/172')


def main():
    with (HERE / "profiles.tsv").open() as stream:
        records = {r["trial"]: r for r in csv.DictReader(stream, delimiter="\t")}
    target = prior.refs.Target()
    require(prior.digest(target.elf.data) == prior.SHA, "node #115")
    before = prior.root(read(PREVIOUS / "records.json"))
    for spec in sys.argv[1:]:
        trial, directory = spec.split("=", 1)
        check(Path(directory), records[trial], target, before)


if __name__ == "__main__":
    main()
