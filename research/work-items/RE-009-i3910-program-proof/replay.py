#!/usr/bin/env python3
"""RE-009 #3910 static replay for the node-runtime PROGRAM initializer on node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path

import bindings as b
from bindings import PC, NODE, sha
from capture import require
import checks
import placement

HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-009-i3910-program-proof/"
OWNER = "node115-fp-node-runtime-program-label-15689d0"
DATA = {placement.H: "header", placement.F: "fde", placement.L: "lsda"}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def table(header, rows):
    return (header + "\n" + "".join("\t".join(map(str, row)) + "\n" for row in rows)).encode()


def inspect():
    require(b.elf.SHA256 == NODE, "unexpected node")
    image = b.elf.load_target()
    source = json.loads((HERE / "compiler.json").read_bytes())
    variants = json.loads((HERE / "variants.json").read_bytes())
    pieces, details = placement.predict(image, source)

    # The first full reference comparison follows both simultaneous erasures.
    controls = Counter()
    info, verified = checks.validate(image, source, pieces, details, controls)
    info["cell"] = checks.cell(image, pieces["cell"], controls)
    checks.prior(image, source, variants, pieces, details, controls)
    checks.mutations(image, source, variants, pieces, details, controls)
    info["node"] = NODE
    info["erasure_fills"] = ["00", "cc"]
    info["erased_bytes"] = sum(row[3] for row in verified)
    info["masks"] = []
    info["owner"] = OWNER
    metadata, entries = bytearray(), []
    for sec in DATA:
        pos, raw = pieces["callback"][sec]
        if sec == placement.L:
            raw = raw[:info["callback"]["frame"]["semantic"]]
        entries.append(dict(section=sec, address=pos, size=len(raw), offset=len(metadata), sha256=sha(raw)))
        metadata.extend(raw)
    require(len(metadata) == 110, "eligible metadata bytes")
    info["unwind"] = entries
    info["controls"] = dict(controls)
    reports = {
        "program.bin": pieces["callback"][".text"][1],
        "unwind.bin": bytes(metadata),
        "records.json": encode(info),
        "compared.tsv": table("object\tsection\taddress\tbytes\tpredicted_sha256\tnode_sha256", verified),
        "fields.tsv": table("owner\toffset\tkind\taddend\tcompiler_reference\tdestination\tsigned_value\tencoding",
                            details["fields"]),
        "anchors.tsv": table("symbol\tpacket\tfile_offset\tbytes\tcandidate_fdes\tmasked_bytes\tunique_pc\tsha256",
                             details["helpers"]),
        "slots.tsv": table("symbol\tsection\tindex\tkind\tslot\tpointee\toperand", details["slots"]),
        "caller-sites.tsv": table("owner\tcall\tsource_symbol\tcalculated_drop", [
            (*row[:-1], hex(row[-1])) for row in details["caller_sites"]]),
        "consumers.tsv": table("owner\tguard_load\tcell_load\tstate_ref\tonce_call\tcleanup\tready_load\tcell",
                               details["consumers"]),
        "inputs.sha256": "".join(f"{digest}  ../{path}\n" for path, digest in sorted(b.READ.items())).encode(),
    }
    return reports, info


def proposals(reports, info):
    data = info["callback"]
    evidence = REL + "records.json"
    row = dict(id=OWNER, component="node-runtime", target="node115", start=PC, end=data["end"],
               label="Shared executable-name initializer reached by ABCI diagnostics (0x15689d0)",
               source_kind="Rust 1.95.0 ThinLTO PROGRAM callback with external GOT, PLT and local drop bindings",
               target_body_sha256=data["sha256"], evidence=evidence,
               boundary_basis="Full node #115 FDE, unmodified compiler CFA and LSDA, whole name STT_FUNC",
               source=dict(path=REL + "program.bin", encoding="binary", offset=0, length=data["end"] - PC,
                           body_sha256=data["sha256"]), relocations=None)
    records = []
    for item in info["unwind"]:
        kind, at = DATA[item["section"]], item["address"]
        records.append(dict(id=f"node115-runtime-program-{kind}-{at:x}", component="node-runtime", target="node115",
                            label=f"PROGRAM callback {kind.upper()} (0x15689d0)",
                            source_kind="Rust compiler unwind record placed between outside FDE and LSDA owners",
                            boundary_basis="Complete search pair, complete FDE or semantic LSDA of the PROGRAM callback",
                            evidence=evidence, section=item["section"], address=at, size=item["size"],
                            source=dict(path=REL + "unwind.bin", encoding="binary", offset=item["offset"],
                                        length=item["size"], body_sha256=item["sha256"]),
                            target_body_sha256=item["sha256"]))
    return dict(schema_version=1, windows=[row], data_windows=records,
                evidence_sha256={REL + name: sha(reports[name]) for name in ("records.json", "program.bin", "unwind.bin")})


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--export", type=Path, help="write derived reports to a fresh directory")
    group.add_argument("--proposals", action="store_true", help="print one replacement plus three data proposals")
    args = parser.parse_args()
    reports, info = inspect()
    if args.export:
        args.export.mkdir(parents=True)
        for name, raw in reports.items():
            (args.export / name).write_bytes(raw)
    else:
        for name, raw in reports.items():
            require((HERE / name).read_bytes() == raw, "stale " + name)
    if args.proposals:
        print(encode(proposals(reports, info)).decode(), end="")
        return
    print("Linux x86-64 node #115", NODE)
    for key in ("callback", "destructor"):
        row = info[key]
        print(key, hex(row["start"]), "raw", row["unplaced"]["raw_equal_bytes"], "fixed",
              row["unplaced"]["equal_non_relocation_bytes"], "placed", row["placed"]["raw_equal_bytes"],
              "of", row["end"] - row["start"], "candidates", len(row["fixed_hits"]), "of", row["equal_length_fdes"])
    print("File-backed cell", json.dumps(info["cell"], sort_keys=True))
    print("Simultaneous erasures", info["erased_bytes"], "bytes each", *info["erasure_fills"])
    print("Rejected", json.dumps(info["controls"], sort_keys=True))
    for name, raw in sorted(reports.items()):
        print(sha(raw), name)
    print("PASS unmasked callback, selected destructor, paired unwind records, cell and dynamic relocation")


if __name__ == "__main__":
    main()
