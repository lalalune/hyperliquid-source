#!/usr/bin/env python3
"""Rebuild the deficit scan with other closure forms and recon codegen-unit counts (negative/selection log).

  experiments.py FORM[,FORM..] CGU[,CGU..]

FORM is one of C, E, F (the bodies below; C is the committed source); a trailing 6 (e.g. C6)
also widens the Account padding to rest: [u64; 6] (0x80-byte Account, a negative control). For each pair the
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
    # C: the committed source (stack (User, &Account) pair, find captures p, o, st).
    "C": None,
    # E: the same filter written with bool::then.
    "E": """        let find = |user: &User, account: &Account| deficits(account, user, p.req, p.cap, o, st);
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let entry = (*user, account);
                let d = find(&entry.0, entry.1);
                (!d.is_empty()).then(|| (entry.0, d))
            })
""",
    # F: no stack pair, the user passed straight from the bucket.
    "F": """        states
            .par_iter()
            .filter_map(|(user, account)| {
                let d = deficits(account, user, p.req, p.cap, o, st);
                if d.is_empty() { None } else { Some((*user, d)) }
            })
""",
}


def main():
    forms, cgus = sys.argv[1].split(","), sys.argv[2].split(",")
    config = v.load_config()
    crate = ROOT / config["crate"]
    main_rs = (crate / "main.rs").read_text()
    a = main_rs.index("        let find =")
    b = main_rs.index("            .collect()", a)
    target = v.Target()
    temp = ROOT / "src" / ".node115-risk-deficit-scan-experiment"
    try:
        for form in forms:
            for cgu in cgus:
                shutil.rmtree(temp, ignore_errors=True)
                shutil.copytree(crate, temp)
                body = FORMS[form.rstrip("6")] or main_rs[a:b]
                if form.endswith("6"):
                    # Padding control: rest: [u64; 6] makes Account 0x80 bytes (bucket 0xa0).
                    lib = (temp / "state" / "lib.rs").read_text()
                    if "pub rest: [u64; 5]," not in lib:
                        raise SystemExit("unexpected state/lib.rs")
                    (temp / "state" / "lib.rs").write_text(lib.replace("pub rest: [u64; 5],", "pub rest: [u64; 6],"))
                (temp / "main.rs").write_text(main_rs[:a] + body + main_rs[b:])
                toml = (temp / "Cargo.toml").read_text()
                if "codegen-units = 13\n" not in toml:
                    raise SystemExit("unexpected Cargo.toml profile")
                (temp / "Cargo.toml").write_text(toml.replace("codegen-units = 13\n", f"codegen-units = {cgu}\n", 1))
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
