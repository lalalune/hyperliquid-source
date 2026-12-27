"""Compare the #115 vault-address entry with three Rust argument bindings."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.parent / "RE-001-i3925-vaults-create-address-entry"
sys.path.insert(0, str(PACKET))
import packet


def substitute(text, old, new):
    if text.count(old) != 1:
        raise ValueError(old)
    return text.replace(old, new)


def bind(src, variant):
    lib = src / "l/src/lib.rs"
    main = src / "bin/src/main.rs"
    fn = "pub fn vault_address("
    pre, body = lib.read_text().split(fn)
    driver = main.read_text()
    if variant == "creator":
        body = substitute(body, "creator: H160", "self")
        body = substitute(body, "hash(&(creator, req))", "hash(&(self, req))")
        owner = "H160"
    elif variant == "associated":
        owner = "CreateVault"
    elif variant == "request":
        owner = "CreateVault"
        body = substitute(body, "creator: H160, req: &CreateVault", "&self, creator: H160")
        body = substitute(body, "req.clone()", "self.clone()")
        driver = substitute(driver, "fn(H160, &CreateVault)", "fn(&CreateVault, H160)")
        driver = substitute(driver, "f(black_box(H160([1; 20])), &r)", "f(&r, black_box(H160([1; 20])))")
    else:
        raise ValueError(variant)
    lib.write_text(pre + "impl " + owner + " {\n" + fn + body + "}\n")
    main.write_text(substitute(driver, "black_box(vault_address as", "black_box("+owner+"::vault_address as"))


def compare(tmp, target, variant):
    src = tmp / variant
    shutil.copytree(PACKET/"harness", src, ignore=shutil.ignore_patterns("target"))
    if variant != "free":
        bind(src, variant)
    dst = tmp / (variant+"-build")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "-j2", "--locked", "--offline",
                    "--quiet", "--target-dir", dst, "--manifest-path", src/"Cargo.toml"],
                   env=dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-Csave-temps -Clinker=true"),
                   check=True)
    objects = packet.Build(str(dst/"release/deps"))
    (obj, fn), = [(obj, f) for obj in objects.objs for f in obj.funcs if "13vault_address17" in f[0]]
    symbol, raw, rel, *_ = fn
    fields = []
    for offset, kind, symbol_ref, addend in rel:
        name = symbol_ref.name or obj.sections[symbol_ref["st_shndx"]].name
        fields.append((offset, kind, addend, packet.strip(name)))
    matches = packet.same_function(target, fn, 0x46dba10)
    print(variant, symbol, len(raw), hashlib.sha256(raw).hexdigest(), len(fields),
          "matches outside relocation fields", matches, flush=True)
    if variant == "free":
        for field, resolution in zip(fields, packet.resolve(target, objects, obj, fn, 0x46dba10), strict=True):
            print("  ", *field, hex(resolution[4]))
    if variant == "request":
        expected = target.read(0x46dba10, len(raw))
        masked = packet.masked(expected, rel)
        diff = [i for i, (a, b) in enumerate(zip(packet.masked(raw, rel), masked)) if a != b]
        print("different offsets outside fields", *(hex(i) for i in diff))
        if not diff or len(raw) != 399:
            raise ValueError("bad request control")
    return raw, fields, matches


if __name__ == "__main__":
    target = packet.Target()
    print(packet.SHA)
    (ROOT/"work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        free, creator, associated, request = [
            compare(Path(tmp), target, name) for name in ("free", "creator", "associated", "request")
        ]
        if not free[2] or free != creator or free != associated or request[2]:
            raise ValueError("unexpected binding result")
