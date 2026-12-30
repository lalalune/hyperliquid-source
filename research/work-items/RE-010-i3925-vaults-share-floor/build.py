"""Compile a floor guard and a one-operator boundary control in the deposit harness."""
from pathlib import Path
import shutil
import subprocess
import sys

BASE = Path("research/work-items/RE-010-i3925-vaults-deposit-snapshot")
library = Path("src/vaults/src/lib.rs").read_text(encoding="utf-8")
ratio = library[library.index("pub const TINY_EPS"):library.index("/// Saturating `f64")]

for arg in sys.argv[1:]:
    out = Path(arg)
    subprocess.run([sys.executable, "-B", BASE/"build.py", out], check=True)
    vault = out/"src/bin/src/vault.rs"
    original = vault.read_text(encoding="utf-8")
    source = original[:original.index("/// a / b")] + ratio + original[original.index("impl Vault {"):]
    binary = out/"release/hl_i3925_dep_bin"
    shutil.copyfile(binary, out/"baseline")
    for label, op in [("strict", "<"), ("inclusive", "<=")]:
        guard = f"""if amount {op} 1e-7 {{
                0.0
            }} else {{
                checked_ratio(amount, total).unwrap_or_default()
            }}"""
        vault.write_text(source.replace("ratio(amount, total)", guard), encoding="utf-8")
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked", "--release",
                        "--manifest-path", out/"src/bin/Cargo.toml", "--target-dir", out,
                        "--", "-Clink-arg=-Wl,--emit-relocs", "-Ccodegen-units=4"], check=True)
        shutil.copyfile(binary, out/label)
        cases = vault.parent/"vault"
        shutil.copyfile("src/node115-vault-redistribution/tests/rational-vectors.txt",
                        cases/"rational-vectors.txt")
        test = Path(__file__).with_name("rows.rs").read_text(encoding="utf-8")
        (cases/"rows.rs").write_text(f"const INCLUSIVE: bool = {str(op == '<=').lower()};\n"+test, encoding="utf-8")
        with vault.open("a") as f:
            f.write("\n#[cfg(test)] mod rows;\n")
        subprocess.run(["cargo", "+1.95.0", "test", "-j4", "--offline", "--locked", "--release",
                        "--manifest-path", out/"src/bin/Cargo.toml", "--target-dir", out,
                        "--", "vault::rows", "--nocapture", "--test-threads=1"], check=True)
