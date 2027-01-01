#!/usr/bin/env python3
"""stage.py NAME OUT: copy the harness of an earlier packet to OUT/src and give it the libraries that #115 has.

Three edits, all in the copy: serde_json becomes the published 1.0.152 (#115 contradicts 1.0.154), a Rust stand-in with the same
entry points replaces the C allocator, and paths become absolute. The sources of the types stay as they are on main, except for the
edits of EDITS, which are listed in README.md."""
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
ITEMS = ROOT / "research/work-items"
HARNESS = {
    "writers": "RE-010-i3912-action-serializers-rmp0814/harness",
    "profiles": "RE-010-i3912-action-serializers-rmp0814/harness",
    "votes": "RE-010-i3912-action-serializers-rmp0814/harness",
    "readers": "RE-010-alt-action-deserializers/harness",
    "clones": "RE-005-i3912-action-clone/harness",
    "clones-local": "RE-005-node115-action-clone-local/harness",
    "deploy": "RE-001-i3912-outcome-deploy-clone/probe",
    "traits": "RE-010-i3912-action-traits-clone-debug/harness",
}


def main(name, out):
    src = Path(out).resolve() / "src-tree"
    shutil.rmtree(src, ignore_errors=True)
    shutil.copytree(ITEMS / HARNESS[name], src, ignore=shutil.ignore_patterns("target", "Cargo.lock"))
    for extra in sorted((HERE / "harness" / name).rglob("*")) if (HERE / "harness" / name).is_dir() else ():
        if extra.is_file():
            to = src / extra.relative_to(HERE / "harness" / name)
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(extra, to)
    if name == "votes":  # RE-005-i3912-qq-token-change/build.sh: other optional flags have their own type, and one more struct of counts
        qq = ITEMS / "RE-005-i3912-qq-token-change"
        shutil.copytree(ROOT / "src/node115-alt-trading-action-serialize", src / "action", ignore=shutil.ignore_patterns("target", "Cargo.lock"))
        v = src / "action/src/vote_global.rs"
        lines = v.read_text().split("\n")
        for i in [*range(201), *range(213, len(lines))]:
            lines[i] = lines[i].replace("Option<bool>", "Option<Flag>")
        v.write_text("\n".join(lines) + (qq / "context.rs").read_text())
        for path in sorted((src / "src/bin").glob("*.rs")):
            path.unlink()
        shutil.copy(qq / "vote.rs", src / "src/bin/votes.rs")
        (src / "src/main.rs").unlink()
        cargo = src / "action/Cargo.toml"
        cargo.write_text(cargo.read_text().replace('path = "../', 'path = "%s/src/' % ROOT).replace("\n[workspace]\n", "\n"))
        cargo = src / "Cargo.toml"
        cargo.write_text(cargo.read_text().replace("../../../../src/node115-alt-trading-action-serialize", "action"))
    if name == "deploy":  # the matched clone of OutcomeDeployOperation, its action, and the stand-in pair of RE-008-node115-string-pair-clone
        lib = src / "src/lib.rs"  # so that the bins can name the operation
        lib.write_text(lib.read_text().replace("use action::{OutcomeDeployOperation, Val", "pub use action::OutcomeDeployOperation;\nuse action::{Val"))
        shutil.copy(ITEMS / "RE-008-node115-string-pair-clone/harness/app/src/main.rs", src / "src/bin/pair.rs")
    if name == "profiles":  # RE-005-i3912-validator-set-rmp: the set and its display crate, no edit
        profiles = ITEMS / "RE-005-i3912-validator-set-rmp"
        shutil.rmtree(src / "src")
        (src / "src").mkdir()
        (src / "display").mkdir()
        shutil.copy(profiles / "set.rs", src / "src/main.rs")
        shutil.copy(profiles / "display.rs", src / "display/lib.rs")
        (src / "display/Cargo.toml").write_text('[package]\nname = "display"\nversion = "0.0.0"\nedition = "2021"\nlicense = "MIT"\npublish = false\n[lib]\npath = "lib.rs"\n')
        cargo = src / "Cargo.toml"
        cargo.write_text(cargo.read_text().replace("[dependencies]\n", '[dependencies]\ndisplay = { path = "display" }\n'))
    if name == "writers":
        shutil.copy(ITEMS / "RE-010-i3912-vault-change-rmp/harness/src/bin/vault_change.rs", src / "src/bin/vault_change.rs")
        cases = (ITEMS / "RE-005-i3912-ledger-copy-bindings/cases.rs").read_text().replace("#[cfg(displayed)]\n", "")
        (src / "src/bin/cases.rs").write_text(cases)
        settle = (ITEMS / "RE-010-node115-user-outcome-settle/harness/src/lib.rs").read_text()
        (src / "src/bin/settle.rs").write_text(settle + "fn main() {\n    std::hint::black_box(settle as fn(_, _, _) -> _);\n}\n")
    for path in sorted(src.rglob("*.toml")):
        if path == src / "action/Cargo.toml":
            continue
        text = path.read_text()
        depth = len((ITEMS / HARNESS[name] / path.relative_to(src)).parent.relative_to(ROOT).parts)
        text = text.replace("../" * depth + "src/", "%s/src/" % ROOT).replace('"../../RE-', '"%s/RE-' % ITEMS)
        text = text.replace("src/node-runtime/vendor/serde_json-1.0.154", "src/global-constants/vendor/serde_json-1.0.152").replace("=1.0.154", "=1.0.152")
        text = re.sub(r"(?m)^tikv-jemalloc(-sys|ator) = \{.*\n", "", text)
        text = text.replace('tikv-jemallocator = "=0.6.0"', 'jem_abi = { path = "jem" }')
        path.write_text(text)
    for path in sorted(src.rglob("*.rs")):
        text = path.read_text()
        if "tikv_jemallocator" in text:
            path.write_text(text.replace("tikv_jemallocator", "jem_abi"))
    jem = src / "jem"
    jem.mkdir()
    (jem / "Cargo.toml").write_text('[package]\nname = "jem_abi"\nversion = "0.0.0"\nedition = "2021"\nlicense = "MIT"\npublish = false\n[lib]\npath = "%s"\n' % (
        ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"))
    if (HERE / "locks" / (name + ".lock")).is_file():
        shutil.copy(HERE / "locks" / (name + ".lock"), src / "Cargo.lock")


main(*sys.argv[1:])
