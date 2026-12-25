"""Build the existing success path in isolation. Run from the repository root."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

if not __debug__:
    raise SystemExit("assertions required")

p = Path(__file__).resolve().parent
w = Path("work/i11361-pair-b").resolve()
w.mkdir(parents=True, exist_ok=True)
os.environ.update(TMPDIR=str(w), CARGO_HOME=str(w/"cargo"), CARGO_TARGET_DIR=str(w/"target"))
src = Path("src/hl-node/src")
base = "898dd468d26a28d03d3d8bd0a01dc2da3c948a75"


print("Rust source base", base)


def checked(path):
    # This negative comparison is frozen at the pre-fix source revision.
    # Validate every sliced file against the corresponding archived input.
    data = subprocess.check_output(["git", "--no-lazy-fetch", "show", f"{base}:{path}"])
    sha = hashlib.sha256(data).hexdigest()
    if f"{sha} {path}" not in (p / "offline.log").read_text().splitlines():
        raise ValueError(f"unexpected historical source: {path}")
    if path.name == "Cargo.lock" and data != path.read_bytes():
        raise ValueError(f"live dependency lock changed: {path}")
    print(sha, path)
    return data.decode().splitlines(keepends=True)


def slices(rows, *ranges):
    return "".join("".join(rows[a-1:b]) for a, b in ranges)


def lines(file, *ranges):
    return slices(checked(src / file), *ranges)


w2 = checked(Path("src/hl-node/tests/evm_rpc_synchronized_ops_w2.rs"))
request = json.loads(w2[401].split('r#"')[1].split('"#')[0])
assert request["method"] == "eth_getBlockByNumber" and request["params"] == ["0x19", True]
print("W2", json.dumps(request, separators=(",", ":")))
checked(Path("src/bincode-fork/Cargo.lock"))
selector = checked(Path("src/node115-block-number-text/src/lib.rs"))
handlers = checked(Path("src/evm-rpc/src/handlers.rs"))
engine = checked(src / "engine.rs")
arm = lines("http_server.rs", (1075, 1079))
assert "evm_rpc_views::format_block_json(block, full_txs)" in arm
blocks = checked(src / "evm_blocks.rs")
selected = (
    slices(selector, (5, 66)) + slices(handlers, (209, 225), (241, 273))
    + "struct Backend {\n" + handlers[330] + "}\nstruct Mirror { backend: Backend }\nimpl Mirror {\n"
    + slices(handlers, (1203, 1241), (1395, 1418), (1678, 1688), (1957, 1984))
    + lines("ledgers.rs", (13, 13), (136, 144))
    + slices(blocks, (28, 70)) + "}\n"
    + slices(blocks, (98, 124), (336, 361)) + "}\n"
    + slices(blocks, (420, 554), (580, 751)) + "}\n"
    + slices(engine, (365, 385))
    + "struct Sample { evm_blocks: EvmBlockStore }\nimpl Sample {\n"
    + slices(engine, (1978, 1980)) + "fn latest_height(&self) -> u64 { 25 }\n}\n"
    + "mod evm_rpc_views { use super::*;\n"
    + lines("http_server/evm_rpc_views.rs", (104, 111), (893, 922), (941, 976))
    + "}\nfn read(eng: &Sample, selector: NumberSelector, full_txs: bool) -> Result<String, ()> {\n"
    + "Ok({\n" + arm + '} else { panic!("outside populated case") } }) }\n'
)
(w/"selected.rs").write_text(selected)
(w/"fixture.rs").write_bytes((p/"fixture.rs").read_bytes())
print("selected.rs", hashlib.sha256(selected.encode()).hexdigest())
subprocess.run(["cargo", "build", "--locked", "--offline", "--quiet", "-j1", "--lib",
                "--manifest-path", "src/bincode-fork/Cargo.toml"], check=True)
subprocess.run(["rustc", "--edition=2024", "-Ccodegen-units=1", "fixture.rs", "--extern",
                "bincode_fork=target/debug/libbincode_fork.rlib", "-Ldependency=target/debug/deps"],
               cwd=w, check=True)
before, after = [subprocess.check_output(["./fixture", op], cwd=w) for op in ("write", "read")]
assert before == after
raw = (w/"evm_blocks.bin").read_bytes()
print("evm_blocks.bin", len(raw), hashlib.sha256(raw).hexdigest())
print("canonical decode == input, truncation and trailing byte rejected, missing height 22 absent")
print("6 populated cases match evm-rpc mirror in each process")
print("write/read processes identical", hashlib.sha256(after).hexdigest())
(w/"payloads.tsv").write_bytes(after)
