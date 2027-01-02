"""Compile only temporary mutations of the owned Rust crate."""
from pathlib import Path
import shutil
import subprocess
import tempfile

crate = Path("src/node115-storage-value-decode")
cases = [
    ("leave partial length", "&rest[rest.len()..]", "rest", "marker_and_length"),
    ("consume short payload", "*input = payload;", "*input = &payload[payload.len()..];", "underflow_does"),
    ("reject before cursor commit", "*input = suffix;", "if length == 32 { *input = suffix; }", "visitor_rejection"),
    ("little endian", ".iter()", ".iter().rev()", "visitor_rejection"),
    ("wrong short payload error", "ReadFailure::Payload", "ReadFailure::Length", "underflow_does"),
]
with tempfile.TemporaryDirectory(dir="work") as tmp:
    base = Path(tmp)
    for file in ["Cargo.toml", "Cargo.lock", "visitor.rs", "tests/binary_cursor.rs"]:
        (base / file).parent.mkdir(exist_ok=True)
        shutil.copyfile(crate / file, base / file)
    src = (crate / "lib.rs").read_text()
    for name, pattern, replacement, test in cases:
        if not (src.count(pattern) == 1):
            raise AssertionError()
        (base / "lib.rs").write_text(src.replace(pattern, replacement))
        result = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked",
                                 "--test", "binary_cursor", test],
                                cwd=base, text=True, capture_output=True)
        failures = [s for s in result.stdout.splitlines()
                    if s.startswith("test " + test) and s.endswith("FAILED")]
        if not (result.returncode == 101 and len(failures) == 1):
            raise AssertionError((result.stdout, result.stderr))
        print(name, failures[0])
