#!/usr/bin/env python3
"""Rebuild the rank scan with other closure forms and recon codegen-unit counts (negative/selection log).

  experiments.py FORM[,FORM..] CGU[,CGU..]

FORM is one of A, B, C, D (the bodies below; C is the committed source). For each pair the
crate is copied to a temporary sibling directory under src/ (its relative paths need that
depth), the form is substituted, the recon crate's codegen-unit count is set (dependencies
stay at 256) and both windows are compared with node #115 exactly as verify.py does.
The temporary directory is removed afterwards. Nothing here runs the captured node.
"""
import importlib.util
import os
import shutil
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
spec = importlib.util.spec_from_file_location("verify", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

FORMS = {
    "A": """        let score = |entry: (User, &Account)| {
            rank(asset, side, oracle, meta, &entry.0, entry.1).map(|r| (entry.0, r))
        };
        states
            .par_iter()
            .filter_map(|(user, account)| score((*user, account)))
""",
    "B": """        let score = |(user, account): (User, &Account)| {
            rank(asset, side, oracle, meta, &user, account).map(|r| (user, r))
        };
        states
            .par_iter()
            .filter_map(|(user, account)| score((*user, account)))
""",
    "C": None,
    "D": """        let score = |entry: &(User, &Account)| rank(asset, side, oracle, meta, &entry.0, entry.1);
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let entry = (*user, account);
                score(&entry).map(|r| (entry.0, r))
            })
""",
}


def main():
    forms, cgus = sys.argv[1].split(","), sys.argv[2].split(",")
    config = v.load_config()
    crate = ROOT / config["crate"]
    main_rs = (crate / "main.rs").read_text(encoding="utf-8")
    a = main_rs.index("        let score =")
    b = main_rs.index("            .collect()", a)
    target = v.Target()
    temp = ROOT / "src" / ".node115-risk-rank-scan-experiment"
    try:
        for form in forms:
            for cgu in cgus:
                shutil.rmtree(temp, ignore_errors=True)
                shutil.copytree(crate, temp)
                body = FORMS[form] or main_rs[a:b]
                (temp / "main.rs").write_text(main_rs[:a] + body + main_rs[b:], encoding="utf-8")
                toml = (temp / "Cargo.toml").read_text(encoding="utf-8")
                if "codegen-units = 14\n" not in toml:
                    raise SystemExit("unexpected Cargo.toml profile")
                (temp / "Cargo.toml").write_text(toml.replace("codegen-units = 14\n", f"codegen-units = {cgu}\n", 1), encoding="utf-8")
                funcs = v.build(temp)
                print(f"== form {form} recon codegen-units {cgu}")
                for item in config["windows"]:
                    start = int(item["start"], 16)
                    extent = target.fde_extent(start)
                    try:
                        body_bytes, rel = v.pick(funcs, item)
                    except ValueError:
                        print(f"  {item['start']} target {extent} B: no single built symbol (inlined)")
                        continue
                    if len(body_bytes) != extent:
                        print(f"  {item['start']} target {extent} B built {len(body_bytes)} B: extent mismatch")
                        continue
                    r = v.bp.compare(body_bytes, target.read(start, extent), v.strip(rel))
                    print(f"  {item['start']} target {extent} B built {len(body_bytes)} B: "
                          f"relocation_qualified={r['relocation_qualified']} raw_equal_bytes={r['raw_equal_bytes']} "
                          f"non_relocation_differences={len(r['non_relocation_difference_offsets'])}")
                sys.stdout.flush()
    finally:
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    os.chdir(ROOT)
    main()
