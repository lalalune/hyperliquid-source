#!/usr/bin/env python3
"""Stage one independent build. Only the previous RE-011 model and jem_abi are inputs."""
import hashlib
from pathlib import Path
import sys

packet = Path(__file__).resolve().parent
work = Path(sys.argv[1])
mode = sys.argv[2]
assert mode in ("baseline", "input", "pair")
items = Path("research/work-items")
original = items / "RE-011-node115-evm-wire-tx-signed-176d6c0" / "harness"
files = {
    "Cargo.toml": "fa55d4cfe5e3aeb7f60e38861cdc49d1a85368bc69986d7d7eb48a90855f75a7",
    "src/main.rs": "9ec07e56f0c7abe9aecd17ad715ed9fa939b26920e0ede879d7dca68dccfa4a6",
    "uses/Cargo.toml": "b54f1c9fca20964b1e8f860f27dc797b149fdf0554f9cd6453ab4af9f230c515",
    "uses/src/lib.rs": "1926180c28cbc3d63512161542ca8555834e1aea36b12c482e2cfd970063fa4a",
    "../../RE-002-node115-deps-wave-join/jem/Cargo.toml":
        "9377340d2094d4b199960301d770e37e84c635f3654d9e529a71c17fc979fffd",
    "../../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs":
        "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789",
}
manifest = work / "subject/harness"
manifest.mkdir(parents=True, exist_ok=True)


def put(rel, data):
    output = manifest / rel
    output.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists() or output.read_bytes() != data:
        output.write_bytes(data)


for path, digest in files.items():
    data = (original / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, path
    if path == "uses/Cargo.toml":
        data = data.replace(b'alloy-eips = "=2.9.0"', b'alloy-eips = "=2.1.1"')
    if path == "uses/src/lib.rs":
        if mode != "baseline":
            take = "input" if mode == "input" else "access_list, input"
            text = data.decode()
            start = text.index("impl From<TxEip7702Wire> for TxEip7702")
            end = text.index("macro_rules! wire", start)
            source = text[start:end].replace("    #[inline]\n", "")
            source = source.replace("        TxEip7702 {",
                                    "        let TxEip7702Wire { " + take + ", .. } = t;\n        TxEip7702 {")
            for field in take.split(", "):
                source = source.replace(f"{field}: t.{field},", f"{field}: {field},")
            data = (text[:start] + source + text[end:]).encode()
        print(mode, path, hashlib.sha256(data).hexdigest())
    put(path, data)
put("Cargo.lock", (packet / "Cargo.lock").read_bytes())
