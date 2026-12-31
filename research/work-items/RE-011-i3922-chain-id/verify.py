"""RE-011 #3922. Rebuild the eth_chainId callback and check its dispatch."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-011-i3922-static-replies"
spec = importlib.util.spec_from_file_location("replies", PREV / "verify.py")
replies = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replies)
rpc, require, digest = replies.rpc, replies.require, replies.digest
deps = rpc.DEPS


def build(sources, keys, variant=None):
    """Compile the two library boundaries before ThinLTO. Never run the linked app."""
    cache = ROOT / "work/regdeps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", deps / "Cargo.toml", "--target-dir", cache, "-j4"], check=True)
    lib = cache / "release/deps"
    alloc, = lib.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=16", "-L", f"dependency={lib}", "-L", ".",
             "--extern", f"support={cache}/release/libsupport.rlib"]
    if variant:
        flags.extend(["--cfg", variant])
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        (path / "main.rs").write_text(rpc.batch6.MAIN)
        externs = []
        for crate, files in sources.items():
            src = path / (crate + ".rs")
            src.write_bytes(b"\n".join(f.read_bytes() for f in files))
            subprocess.run([*flags, *externs, "--crate-type=rlib", src.name], cwd=path, check=True)
            externs.extend(["--extern", f"{crate}=lib{crate}.rlib"])
        subprocess.run([*flags, "--extern", f"tikv_jemallocator={alloc}", "--extern",
                        "model=libmodel.rlib", "--crate-name=app", "-C", "lto=thin", "-C",
                        "save-temps", "main.rs", "-o", "app"], cwd=path, check=True)
        functions = {}
        for file in sorted(path.glob("app.model*.rcgu.o")):
            data = file.read_bytes()
            elf = rpc.ELFFile(io.BytesIO(data))
            for names, code, _ in rpc.batch6.object_functions(data):
                name = names[0]
                if any(key in name for key in keys):
                    section = elf.get_section_by_name(".gcc_except_table." + name)
                    require(name not in functions, "duplicate function")
                    functions[name] = code, rpc.references(data, name), section.data()
        return functions


def verify_body(read, fdes, start, built, dest, forward, reverse):
    code, refs, lsda = built
    fde = fdes[start]
    body = read(start, fde["end"] - start)
    rels, comparison = replies.compare(start, code, body, refs, dest, forward, reverse)
    require(lsda == read(fde["lsda"], len(lsda), ".gcc_except_table"), "exception table")
    return dict(start=start, end=fde["end"], fde=fde, relocations=rels, comparison=comparison,
                source_body_sha256=digest(code), target_body_sha256=digest(body),
                lsda_hex=lsda.hex(), call_sites=rpc.call_sites(lsda, 0))


def controls(read, fdes, start, built, dest, variant, crossed):
    code, refs, _ = built
    body = read(start, fdes[start]["end"] - start)
    print("variant", len(variant[0]), digest(variant[0]))
    for label, candidate, masks, mapping in [
        ("source variant", variant[0], variant[1], dest),
        ("short", code[:-1], refs, dest),
        ("opcode", bytes([code[0] ^ 1])+code[1:], refs, dest),
        ("missing", code, refs[1:], dest),
        ("crossed", code, refs, crossed),
    ]:
        try:
            replies.compare(start, candidate, body, masks, mapping, {}, {})
        except ValueError as error:
            print(label, "rejected", error)
        else:
            raise ValueError(f"{label} accepted")


def save(folder, sources, records, bodies, write, extra=()):
    inputs = [p for files in sources.values() for p in files]
    inputs += [PREV / "verify.py", replies.PREV, rpc.ROUTES, rpc.PREFIX / "verify.py",
               Path(rpc.batch6.__file__), deps / "support.rs", deps / "Cargo.toml", deps / "Cargo.lock",
               Path(__file__).resolve(), *extra]
    totals = rpc.batch6.summarize([r["comparison"] for r in records])
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(folder.name, rpc.SHA, version, totals)
    doc = dict(packet=folder.name, component="evm-rpc", issue=3922, target_sha256=rpc.SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in inputs}, totals=totals, records=records)
    for file, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bodies)]:
        if write:
            (folder / file).write_bytes(value)
        else:
            require((folder / file).read_bytes() == value, f"rebuild drift: {file}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="also the default")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    sources = {"rpc": [PREV / "rpc.rs", HERE / "spec.rs"], "model": [HERE / "harness.rs"]}
    keys = ("chain28", "FnOnce40call_once")
    funcs = build(sources, keys)
    name, = [n for n in funcs if keys[0] in n]
    alt, = [v for n, v in build(sources, keys, "adjacent_field").items() if keys[0] in n]
    read, fdes, ptr, _ = rpc.target()
    route, = [r for r in json.loads(rpc.ROUTES.read_bytes())["routes"] if r["method"] == "eth_chainId"]
    desc = int(route["descriptor"], 16)
    start, once = ptr[desc+40], ptr[desc+24]
    require(route["tag"] == 0 and ptr[desc+32] == start == 0x2d01390 and once == 0x2dd5800,
            "dispatch")
    require(ptr[0x64e2200] == 0x46f3eb0 and read(int(route["literal"], 16), 11, ".rodata")
            == b"eth_chainId", "lookup or literal")
    dest = {**replies.FIXED, "rpc7network": 0x64e2200, "MethodResponse8response": 0x22d6660,
            "drop_in_place$LT$rpc..Id": 0x2df9080}
    forward, reverse = {}, {}
    record = verify_body(read, fdes, start, funcs[name], dest, forward, reverse)
    require(len(record["relocations"]) == 12, "callback edges")
    shim, = [n for n, (_, edges, _) in funcs.items() if any(s == name for *_, s in edges)]
    targets = {name: start, "drop_slow": 0x64e6eb8, "_Unwind_Resume": 0x63f0a50,
               "panic_in_cleanup": 0x64df4c0}
    witness = verify_body(read, fdes, once, funcs[shim], targets, forward, reverse)
    record.update(method=route["method"], symbol=name, source_offset=0, descriptor=desc,
                  selector=ptr[0x64e2200], consuming_witness=witness)
    print(route["method"], hex(start), "LSDA", len(funcs[name][2]), "FnOnce witness", hex(once))
    controls(read, fdes, start, funcs[name], dest, alt, {**dest, "MethodResponse8response": 0x22d02d0})
    save(HERE, sources, [record], funcs[name][0], args.write)


if __name__ == "__main__":
    main()
