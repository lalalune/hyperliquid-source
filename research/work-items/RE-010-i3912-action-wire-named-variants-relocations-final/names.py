#!/usr/bin/env python3
"""names.py OUT: copy the probes of RE-002-node115-deps-wave-operations, -requests and -deployments to OUT and give their enums the names of #115.

names.tsv lists enum, variant and wire name. The probes named variants by their wire letters, which their code does not show.
Only names change, and serde_json becomes 1.0.152: every renamed variant keeps its wire name in a serde attribute. OUT must be three folders below the repository root.
"""
import csv
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
TYPES = {"TemplateRole": "UnvalidatedTemplateRole", "SubDeployerVariant": "OutcomeSubDeployerActionVariant"}  # in outcome.rs
NAMES = list(csv.DictReader((HERE / "names.tsv").open(), delimiter="\t"))


def renamed(text):
    for enum in dict.fromkeys(n["harness enum"] for n in NAMES):
        head = "pub enum %s {\n" % enum
        if head not in text:
            continue
        assert text.count(head) == 1, enum
        start = text.index(head) + len(head)
        end = text.index("\n}\n", start)
        body = text[start:end]
        for n in NAMES:
            if n["harness enum"] == enum and n["harness variant"] != n["name"]:
                was, wire, name = n["harness variant"], n["wire name"], n["name"]
                attribute = r'(?:    #\[serde\(rename = "%s"\)\]\n)' % wire + ("?" if was == wire else "")
                body, count = re.subn(r"(?m)^%s    %s\b(?=[ (,{])" % (attribute, was),
                                      '    #[serde(rename = "%s")]\n    %s' % (wire, name), body)
                assert count == 1, (enum, was, count)
        text = text[:start] + body + text[end:]
    for n in NAMES:
        if n["harness enum"] != n["enum"]:
            text = re.sub(r"\b%s\b" % n["harness enum"], n["enum"], text)
    return text


if __name__ == "__main__":
    out = Path(sys.argv[1]).resolve()
    assert out.relative_to(ROOT).parts and len(out.relative_to(ROOT).parts) == 2, "OUT/<probe> must be three folders below the root"
    for probe in ("operations", "requests", "deployments"):
        packet, copy = ROOT / ("research/work-items/RE-002-node115-deps-wave-" + probe), out / probe
        shutil.copytree(packet, copy, ignore=shutil.ignore_patterns("*.bin", "census*", "*.md", "*.log", "MANIFEST*"))
        for path in sorted(copy.glob("src/*.rs")):
            text = path.read_text()
            new = renamed(text) if path.name == "vote.rs" else re.sub(r"\bvote::DeployerChange\b", "vote::ValidatorL1VoteAction", text)
            for was, name in TYPES.items():
                new = re.sub(r"\b%s\b" % was, name, new)
            path.write_text(new)
        for path in (copy / "Cargo.toml", copy / "Cargo.lock"):  # the probes take 1.0.157, which #115 contradicts
            text = path.read_text()
            new = text.replace("src/node115-db/vendor/serde_json-1.0.157", "src/global-constants/vendor/serde_json-1.0.152").replace("1.0.157", "1.0.152")
            assert text != new and new.count("1.0.152") == (1 if path.suffix == ".lock" else 2)
            path.write_text(new)
        manifest = copy / "jem/Cargo.toml"  # its source is in a neighbouring packet
        manifest.write_text(manifest.read_text().replace('"../../RE-', '"../../../../research/work-items/RE-'))
    # The workspace harness of the first-party census, which has the struct of three more windows; a Rust stand-in replaces the C allocator.
    copy = out / "workspace"
    shutil.copytree(ROOT / "research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census/harness", copy)
    shutil.copytree(out / "operations/jem", copy / "jem")
    shutil.copy(HERE / "workspace.lock", copy / "Cargo.lock")
    for name, was, new in (("lib_fp/Cargo.toml", "=1.0.154", "=1.0.152"),
                           ("bin_fp/Cargo.toml", 'tikv-jemallocator = "=0.6.0"', 'jem_abi = { path = "../jem" }'),
                           ("bin_fp/src/main.rs", "tikv_jemallocator::", "jem_abi::"),
                           ("Cargo.toml", '"bin_fp"]', '"bin_fp", "jem"]')):
        text = (copy / name).read_text()
        assert was in text, (name, was)
        (copy / name).write_text(text.replace(was, new))
