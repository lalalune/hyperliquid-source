"""Recover the compiler case offsets of NodeError and ClientBlocksError."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import SHA256, require

JUMP = runpy.run_path(str(HERE.parent / "RE-012-node115-node-runtime-jump-tables/jumptables.py"))
BUILDS = {
    "RE-005-node115-transport-runtime-logic-byte-matches": {
        0x2E464F0: (44, 7), 0x564A710: (36, 22), 0x5A8A880: (36, 22),
        0x5AAA0C0: (10, 7), 0x5A2D540: (18, 7),
    },
    "RE-005-node115-transport-runtime-logic-wave2-byte-matches": {0x564AD60: (26, 22)},
}


def build(folder, source):
    # Use the packets' embedded Rust unchanged. Keep the temporary objects
    # until both the function digest and the .rodata RELA entries are read.
    libs = {"dep_types": source["DEP_TYPES_RS"]}
    name = "transport_runtime_w2"
    if "BINCODE_FORK_LIB_RS" in source:
        name = "transport_runtime"
        libs["bincode_fork"] = source["BINCODE_FORK_LIB_RS"]
    common = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=true"]
    args = []
    for lib, code in libs.items():
        (folder / (lib + ".rs")).write_text(code)
        out = "lib" + lib + ".rlib"
        subprocess.run(common + ["--crate-name=" + lib, "--crate-type=rlib", "-C", "embed-bitcode=yes",
                                 "-o", out, lib + ".rs"], cwd=folder, check=True)
        args += ["--extern", lib + "=" + out]
    (folder / "main.rs").write_text(source.get("NODE_RUNTIME_MAIN_RS") or source["MAIN_RS"])
    subprocess.run(common + ["--crate-name=" + name, "--crate-type=bin", "-C", "lto=thin",
                             "-C", "codegen-units=16", "-C", "save-temps", *args,
                             "-o", name, "main.rs"], cwd=folder, check=True)
    return sorted(folder.glob(name + ".*.rcgu.o"))


def recover(image, packet, wanted, folder):
    source = HERE.parent / packet / "verify.py"
    evidence = json.loads((source.parent / "records.json").read_bytes())
    require(evidence["binary_sha256"] == SHA256, "compiler evidence target")
    windows = {r["start"]: r for r in evidence["windows"] if r["start"] in wanted}
    require(windows.keys() == wanted.keys(), "missing body")
    objects = build(folder, runpy.run_path(str(source)))
    candidates = {}
    for path in objects:
        for name, (_, _, body, _) in JUMP["extract"].functions(str(path)).items():
            key = sha256(body).hexdigest()
            if key not in {r["body_sha256"] for r in windows.values()}:
                continue
            table, = JUMP["tables_of"](str(path), name)
            require(candidates.setdefault(key, table) == table, "ambiguous table")
    rows = []
    for start, (field, count) in wanted.items():
        w = windows[start]
        key = w["body_sha256"]
        table = candidates[key]
        require(table["field"] == field, "wrong operand")
        positions, offsets = zip(*table["cells"])
        require(list(positions) == list(range(0, 4*count, 4)), "incomplete table")
        address = start + field + 4 + image.i32(start + field)
        require(all(image.i32(address+p) + address == start+x for p, x in table["cells"]), "case mismatch")
        print(hex(start), hex(address), key, len(offsets), "equal")
        rows.append(dict(start=start, size=w["size"], compiled=key, field=field,
                         table=address, cases=list(offsets)))
    return dict(source=sha256(source.read_bytes()).hexdigest(), rows=rows)


def main():
    data = JUMP["NODE"].read_bytes()
    require(sha256(data).hexdigest() == SHA256, "target")
    image = JUMP["Image"](data)
    print("Linux x86-64 #115", SHA256)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    results = {}
    for packet, wanted in BUILDS.items():
        with tempfile.TemporaryDirectory() as folder:
            results[packet] = recover(image, packet, wanted, Path(folder))
    path = HERE / "errors.json"
    payload = (json.dumps(dict(target=SHA256, builds=results), indent=2, sort_keys=True)+"\n").encode()
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(payload)
    require(path.read_bytes() == payload, "error table evidence")


if __name__ == "__main__":
    main()
