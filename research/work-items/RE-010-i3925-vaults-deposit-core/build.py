"""Integrate the deposit probe with the locked constructor and drop harness."""
from pathlib import Path
import hashlib
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
ORIGINAL = ITEMS / "RE-001-i3925-vaults-deposit-output-drop/harness"
RATIO = ITEMS / "RE-007-node115-vaults-identity-batch-7/harness/ratio/src/lib.rs"
CASES = Path("src/vaults/tests/deposit_move_core_115.tsv")


def edit(source, old, new):
    if source.count(old) != 1:
        raise ValueError(old)
    return source.replace(old, new)


def compose(out, split):
    root = out / "src"
    shutil.copytree(ORIGINAL, root, ignore=shutil.ignore_patterns("target"))
    base = root / "base/src"
    source = (base / "vault.rs").read_text(encoding="utf-8")
    fields = """pub share: f64, pub deposited: u64, pub net: i64,
    pub mid: Time, pub last: Time,"""
    source = edit(source, "pub unread: [u64; 6],", fields)
    source = edit(source, "    V4,", "    V4(f64, User),")
    source = edit(source, "use chrono::NaiveDateTime;", "pub type Time = [u32;3];")
    source = edit(source, "create_time: NaiveDateTime", "create_time: Time")
    source = source[:source.index("/// Pass-through")] + source[source.index("/// Text limit"):]
    source += "\n" + (HERE / "deposit.rs").read_text(encoding="utf-8")
    ctor = root / "l1/src/vault_new.rs"
    s = edit(ctor.read_text(encoding="utf-8"), "use chrono::NaiveDateTime;",
             "use hl_i3925_b2_base::vault::Time as NaiveDateTime;")
    s = edit(s, "leader, initial_usd, time", "leader, signed, time")
    if split:
        source = edit(source, "    Tagged,", "    Tagged(u32),")
        source = edit(source, "Relationship::Tagged) && user", "Relationship::Tagged(0)) && user")
        source = edit(source, "Relationship::Tagged)", "Relationship::Tagged(_))")
        s = edit(s, "Relationship::Tagged", "Relationship::Tagged(0)")
    ctor.write_text(s.replace("&Context", "&mut Context"), encoding="utf-8")
    (base / "vault.rs").write_text(source, encoding="utf-8")
    model = Path("src/vaults/src/deposit.rs").read_text(encoding="utf-8")
    sets = model[model.index("pub const PROTECTED_VAULT_SET_A"):model.index("/// Depositor record layout")]
    helpers = RATIO.read_text(encoding="utf-8").split("/// Control:")[0].replace("#![forbid(unsafe_code)]", "")
    helpers = edit(helpers, "#[inline(never)]", "#[track_caller]\n#[inline(never)]")
    (base / "helpers.rs").write_text(helpers + "\n" + sets.replace("Address;", "crate::User;")
                                     + (HERE / "helpers.rs").read_text(encoding="utf-8"), encoding="utf-8")
    shutil.copyfile(HERE / "vectors.rs", base / "vectors.rs")
    if hashlib.sha256(CASES.read_bytes()).hexdigest() != (
            "04dbd356568337008d62c0179f5b5b36e8a3ceddb69f5341da318b1d08de25d2"):
        raise ValueError("fixture drift")
    shutil.copyfile(CASES, base / "cases.tsv")
    with (base / "lib.rs").open("a") as f:
        f.write("\npub mod helpers;\n#[cfg(test)] mod vectors;\n")


def run(out, split=False):
    compose(out, split)
    for package, flags in [("bin", ["-Clink-arg=-Wl,--emit-relocs"]),
                           ("base", ["--check-cfg=cfg(split)"] + (["--cfg=split"] if split else []))]:
        tests = ["--tests"] if package == "base" else []
        subprocess.run(["cargo", "+1.95.0", "rustc", *tests, "-j4", "--offline", "--locked",
                        "--release", "--manifest-path", str(out / f"src/{package}/Cargo.toml"),
                        "--target-dir", str(out), "--", *flags], check=True)
    binary, = [p for p in (out / "release/deps").glob("hl_i3925_b2_base-*") if not p.suffix]
    subprocess.run([binary], check=True)


def two_units(out, separate=False, clamp=False):
    # Vary only the base crate. Leave the constructor crate at 256.
    compose(out, False)
    if separate:
        module = out / "src/base/src/vault.rs"
        s = edit(module.read_text(encoding="utf-8"), "fn equity(v: &Vault, view: &View)",
                 "fn equity(v: &Vault, view: &View, relation: &Relationship)")
        s = edit(s, "Parent(children) = &v.relationship", "Parent(children) = relation")
        module.write_text(edit(s, "let equity = equity(v, &view);",
                               "let equity = equity(v, &view, &v.relationship);"), encoding="utf-8")
    if clamp:
        base = out / "src/base/src"
        module = base / "vault.rs"
        s = module.read_text(encoding="utf-8")
        start, end = s.index("fn position("), s.index("fn equity(")
        module.write_text(s[:start] + """fn position(product: f64) -> i64 {
    crate::finite_clamp(product, i64::MIN as f64, i64::MAX as f64) as i64
}

""" + s[end:], encoding="utf-8")
        prior = ITEMS / "RE-007-node115-vaults-identity-batch-5/harness/base/src/lib.rs"
        code = prior.read_text(encoding="utf-8")
        with (base / "lib.rs").open("a") as f:
            f.write("\n" + code[code.index("pub fn finite_clamp"):])
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked", "--release",
                    "--manifest-path", str(out / "src/bin/Cargo.toml"), "--target-dir", str(out),
                    "--config", "profile.release.package.hl_i3925_b2_base.codegen-units=2",
                    "--", "-Clink-arg=-Wl,--emit-relocs"], check=True)


if __name__ == "__main__":
    first, second = map(Path, sys.argv[1:])
    run(first)
    run(second)
    run(first / "split", True)
    two_units(first / "two")
    two_units(second / "two")
    two_units(first / "relation", True)
    two_units(second / "relation", True)
    two_units(first / "strict", True, True)
    two_units(second / "strict", True, True)
