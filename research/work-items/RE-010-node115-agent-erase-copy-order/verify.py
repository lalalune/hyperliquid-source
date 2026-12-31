"""Controlled source experiment for the ten #3914 partial erase differences."""
import argparse
import concurrent.futures
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARTIAL = HERE.parent / "RE-010-node115-agent-erase-partial"
IDENTITY = HERE.parent / "RE-010-node115-agent-erase-identity"
spec = importlib.util.spec_from_file_location("partial", PARTIAL / "verify.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
from erase_links import ARCHIVES, same_code

DIFF = [903, 904, 906, 907, 908, 909, 910, 912, 913, 917]
BEGIN, END = 0x387, 0x396


def prepare(directory):
    harness = directory / "harness"
    shutil.copytree(PARTIAL / "harness", harness)
    # Give the existing utility crate precisely the l1 crate's chrono dependency.
    chrono, = [line for line in (harness / "l1/Cargo.toml").read_text().splitlines()
               if line.startswith("chrono =")]
    with (harness / "util/Cargo.toml").open("a") as f:
        f.write("\n[dependencies]\n" + chrono + "\n")
    versions = harness / "Cargo.lock"
    old = versions.read_text()
    stub = 'name = "hl_l1s_agerase_util"\nversion = "0.0.0"\n'
    p.require(old.count(stub) == 1, "utility lock entry")
    versions.write_text(old.replace(stub, stub + 'dependencies = [\n "chrono",\n]\n'))
    src = harness / "l1/src/lib.rs"
    text = src.read_text()
    left = text.index("let until = ")
    right = text.index("set.insert((agent.address, until));", left)
    expr = text[left + len("let until = "):right].strip().removesuffix(";")
    expr = expr.replace("hl_l1s_agerase_util::duration_from_secs_f64(6.0)", "duration_from_secs_f64(secs)")
    p.require(expr.count("duration_from_secs_f64(secs)") == 1, "deadline expression")
    with (harness / "util/src/lib.rs").open("a") as f:
        f.write("\nuse chrono::{NaiveDateTime, TimeDelta};\n"
                "pub fn deadline(now: &NaiveDateTime, secs: f64) -> NaiveDateTime {\n"
                "    " + expr + "\n}\n")
    before, after = text[:left], text[text.index("\n", right):]
    call = "hl_l1s_agerase_util::deadline(now, 6.0)"
    variants = {
        "local": f"let until = {call}; set.insert((agent.address, until));",
        "direct": f"set.insert((agent.address, {call}));",
    }
    return src, {key: before + value + after for key, value in variants.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="record stable results and save raw probes under work/")
    args = parser.parse_args()
    target, fde, _ = p.target()
    rows = p.rows()
    archived = {}
    for label, packet in [("local", PARTIAL), ("direct", IDENTITY)]:
        key = "partial" if label == "local" else "identity"
        body = (packet / "body.bin").read_bytes()
        p.require((p.digest(body), p.digest((packet / "records.json").read_bytes())) == ARCHIVES[key],
                  "archive drift")
        archived[label] = body
    results, live = {}, {}
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        # Preserve the directory depth so that all dependency paths stay intact.
        p.HERE = Path(tmp) / "experiment"
        src, variants = prepare(p.HERE)
        dirs = [Path(tmp) / "first", Path(tmp) / "second"]
        for label, source in variants.items():
            src.write_text(source)
            # Reuse only the two independent build directories. A missed
            # rebuild necessarily fails the opposite archived comparison.
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                first, second = pool.map(p.build, dirs)
            p.require(first == second, "paired build drift")
            body, _ = first
            live[label] = body
            links = p.prove_links(p.HERE, *dirs, body, rows, p.SYMBOL, p.CARGO, partial=True)
            same_code(body, archived[label], rows)
            comparison = p.compare(body, target, rows)
            differences = comparison["non_relocation_difference_offsets"]
            p.require(differences == (DIFF if label == "local" else []), "unexpected result")
            results[label] = dict(source_sha256=p.digest(source.encode()),
                                  reference_body_sha256=p.digest(archived[label]),
                                  copy_hex=body[BEGIN:END].hex(),
                                  differences=differences,
                                  equal_non_relocation_bytes=comparison["equal_non_relocation_bytes"],
                                  fields=links["relocation_sites"],
                                  corruptions=links["bad_displacements_rejected"],
                                  sibling_rejected=links["sibling_redirection_rejected"])
            print(json.dumps(dict(variant=label, live_body_sha256=p.digest(body),
                                  **results[label]), sort_keys=True))
            if args.write:
                out = work / "agent-erase-copy-order"
                out.mkdir(exist_ok=True)
                (out / (label + ".bin")).write_bytes(body)
                (out / (label + ".json")).write_text(
                    json.dumps(dict(links=links, comparison=comparison), indent=2, sort_keys=True) + "\n")
    delta = p.compare(live["local"], live["direct"], rows)
    p.require(delta["non_relocation_difference_offsets"] == DIFF, "unrelated code changed")
    for i in range(BEGIN, END):
        bad = bytearray(live["direct"])
        bad[i] ^= 1
        p.require(p.compare(bad, target, rows)["non_relocation_difference_offsets"] == [i],
                  "copy corruption")
    report = dict(target_sha256=p.SHA, target_body_sha256=p.digest(target), fde=fde,
                  target_copy_hex=target[BEGIN:END].hex(),
                  controls=END - BEGIN, variants=results)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(payload)
    p.require(path.read_text() == payload, "report drift")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        if exc.stderr:
            print(exc.stderr.decode(errors="replace"))
        raise
