"""Run the independent byte visitor offline without changing either production workspace."""
import json
import subprocess
import tempfile
import tomllib
from pathlib import Path

root = Path.cwd()
package = root / "src/hl-node"
vendors = tomllib.loads((package / "Cargo.toml").read_text())["patch"]["crates-io"]
def path_entry(path):
    return "{ path = " + json.dumps(str(path.resolve())) + " }"

with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    manifest = [
        '[package]', 'name = "quoted-byte-comparison"', 'version = "0.1.0"', 'edition = "2024"',
        '[[bin]]', 'name = "compare"', 'path = "reference.rs"', '[dependencies]',
        "node115-json-string-scanner = " + path_entry(root / "src/node115-json-string-scanner"),
    ]
    for name in ("serde_core", "serde_json"):
        manifest.append(f"{name} = " + path_entry(package / vendors[name]["path"]))
    manifest.append("[patch.crates-io]")
    for name, source in vendors.items():
        manifest.append(f"{name} = " + path_entry(package / source["path"]))
    (work / "Cargo.toml").write_text("\n".join(manifest) + "\n")
    (work / "reference.rs").write_bytes(Path(__file__).with_name("reference.rs").read_bytes())
    subprocess.run(["cargo", "run", "--offline", "--quiet", "--manifest-path", str(work / "Cargo.toml")], check=True)
