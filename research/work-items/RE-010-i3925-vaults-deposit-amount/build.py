"""Link the deposit caller, amount helper and typed lookups in one ThinLTO build."""
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SNAP = Path("research/work-items/RE-010-i3925-vaults-deposit-snapshot")
lib = Path("src/vaults/src/lib.rs").read_text(encoding="utf-8")
ratio = lib[lib.index("pub const TINY_EPS"):lib.index("/// Saturating `f64")]


def build(out):
    subprocess.run([sys.executable, "-B", SNAP/"build.py", out], check=True)
    src = out/"src"
    root = src/"bin/src"
    shutil.copyfile(HERE/"Cargo.lock", src/"Cargo.lock")
    shutil.copyfile(HERE/"amount.rs", root/"amount.rs")
    shutil.copyfile(HERE/"base.rs", src/"base/src/lib.rs")
    manifest = src/"bin/Cargo.toml"
    with manifest.open("a") as file:
        file.write('indexmap = "=2.10.0"\n')
    main = root/"main.rs"
    main.write_text(main.read_text(encoding="utf-8").replace("mod vault;", "mod vault;\nmod amount;")
                    .replace("vault::anchor();", "vault::anchor();\n    amount::anchor();"), encoding="utf-8")
    vault = root/"vault.rs"
    t = vault.read_text(encoding="utf-8")
    t = (t[:t.index("/// Argument bundle")] + "use crate::amount::Accounts as AmountContext;\n\n"
         + t[t.index("/// 12-byte"):t.index("/// a / b")] + ratio + t[t.index("impl Vault {"):])
    vault.write_text(t.replace("ratio(amount, total)",
        "if amount < 1e-7 { 0.0 } else { checked_ratio(amount,total).unwrap_or_default() }"), encoding="utf-8")
    hybrid = root/"vault/l1_map.rs"
    source = hybrid.read_text(encoding="utf-8")
    first = source.index("impl<K: Ord, V> FromIterator")
    last = source.index("#[inline(never)]", source.index("Self::from_sorted_unique(rows)", first))
    source = source[:first] + (HERE/"map.rs").read_text(encoding="utf-8") + "\n" + source[last:]
    hybrid.write_text(source.replace("#[inline]\n    fn from_sorted_unique",
                                     "#[inline(always)]\n    fn from_sorted_unique"), encoding="utf-8")
    args = ["--offline", "--locked", "-j4", "--release", "--manifest-path", manifest, "--target-dir", out]
    base = src/"base/src/lib.rs"
    production = (HERE/"base.rs").read_text(encoding="utf-8")
    amount = root/"amount.rs"
    original = vault.read_text(encoding="utf-8")
    for label in ("direct", "prior", "control", "single", "linked"):
        base.write_text(production.split("#[inline(never)]\npub fn sorted_amounts")[0]
                        if label == "direct" else production.split("#[inline(never)]\npub fn amount_tree")[0]
                        if label in ("prior", "control") else production, encoding="utf-8")
        units = 11 if label in ("single", "linked") else 12
        shutil.copyfile(HERE/"amount.rs", amount)
        if label == "linked":
            vault.write_text(original.replace("pub fn anchor() {", "pub fn anchor() {\n"
                "    black_box(L1Map::<User, f64>::from_iter::<Vec<(User, f64)>> as *const ());"), encoding="utf-8")
        if label == "control":
            source = amount.read_text(encoding="utf-8")
            assert source.count("black_box(alt::<16> as *const ());") == 1
            amount.write_text(source.replace("black_box(alt::<16> as *const ());", ""), encoding="utf-8")
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                        f"-Ccodegen-units={units}"], check=True)
        shutil.copyfile(out/"release/hl_i3925_dep_bin", out/label)
    subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--config",
                    "profile.release.package.hl_i3925_dep_base.codegen-units=6",
                    "--", "-Clink-arg=-Wl,--emit-relocs", "-Ccodegen-units=11"], check=True)
    shutil.copyfile(out/"release/hl_i3925_dep_bin", out/"sorted")
    for opt in (2, 3):
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--config",
                        "profile.release.package.hl_i3925_dep_base.codegen-units=5", "--config",
                        "profile.release.package.hl_i3925_dep_base.opt-level=2",
                        "--", "-Clink-arg=-Wl,--emit-relocs", "-Ccodegen-units=11",
                        f"-Copt-level={opt}"], check=True)
        shutil.copyfile(out/"release/hl_i3925_dep_bin", out/f"drivers{opt}")
    # Give the base crate users of both VecDeque growth specializations.
    linked = vault.read_text(encoding="utf-8")
    start = linked.index("/// 12-byte")
    end = linked.index("#[repr(u32)]", start)
    vault.write_text(linked[:start] + "use hl_i3925_dep_base::{FollowerState, Time};\n\n" + linked[end:], encoding="utf-8")
    base.write_text(production.replace("Time", "AccountTime") + "\n" + (HERE/"ring.rs").read_text(encoding="utf-8"), encoding="utf-8")
    for units in (7, 10):
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                        f"-Ccodegen-units={units}"], check=True)
        shutil.copyfile(out/"release/hl_i3925_dep_bin", out/f"ring{units}")
    # Keep two more alignments live in the base crate during ThinLTO.
    saved = main.read_text(encoding="utf-8")
    main.write_text(saved.replace("vault::anchor();", "vault::anchor();\n"
        "    std::hint::black_box(hl_i3925_dep_base::append_extra as *const ());\n"
        "    std::hint::black_box(hl_i3925_dep_base::append_wide as *const ());"), encoding="utf-8")
    base.write_text(base.read_text(encoding="utf-8") + "\n" + (HERE/"alignment.rs").read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                    "-Ccodegen-units=7"], check=True)
    shutil.copyfile(out/"release/hl_i3925_dep_bin", out/"aligned")
    main.write_text(saved, encoding="utf-8")
    vault.write_text(linked, encoding="utf-8")
    base.write_text(production, encoding="utf-8")
    shutil.copyfile(HERE/"amount.rs", root/"amount.rs")
    subprocess.run(["cargo", "+1.95.0", "test", *args, "--", "amount::tests", "duplicate_cutovers"], check=True)


for arg in sys.argv[1:]:
    build(Path(arg))
