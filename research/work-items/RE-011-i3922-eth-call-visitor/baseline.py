"""Measure the original macro probe without the iterator consumer. MIT."""
import sys
from pathlib import Path
from check import A, MACRO, digest, name, readers, require, unwind

d = Path(sys.argv[1])
for f in ("Cargo.lock", "Cargo.toml", "src/lib.rs", "src/main.rs"):
    require((d / f).read_bytes() == (MACRO / f).read_bytes(), f)
target = unwind.load_target()
size = target.frame(A)["range"]
found = []
for path in sorted((d / "target/release/deps").glob("evm_rpc_api-*evm_rpc_api*.rcgu.o.rcgu.o")):
    if "no-opt" in path.name:
        continue
    obj = unwind.Object(path.read_bytes())
    for names, sec, pos, n in obj.functions():
        if not any("18deserialize_struct" in s and "ParamsObject" in s for s in names):
            continue
        if "BlockOverrides" not in name(names[0]):
            continue
        body, mask = obj.body(sec, pos, n)
        found.append((n, digest(body), len(mask), len(obj.frame(sec, pos)["sites"])))
result, = found
require(result[0] == 5946 and size == 6175, "baseline extent")
print(readers.SHA, hex(A), size, digest(target.body(A, size)))
print("source length, hash, fields, LSDA rows", *result)
