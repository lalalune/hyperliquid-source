"""Build the offline Rayon probe and extract both StackJob variants."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Object, require

HERE = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-gnu"
FLAGS = ["cargo", "+1.95.0", "rustc", "--release", "--target", TARGET, "--offline",
         "--locked", "--lib", "--", "-Csave-temps", "-Crelocation-model=pie"]


def labels(obj, s, kind):
    name = obj.symbol(s)
    if kind == 2:
        # Keep the section class. LTO-generated anonymous IDs vary by build root.
        return name.split("..Lanon.")[0]
    return re.sub(r"17h[0-9a-f]{16}E$", "", name.split(".llvm.")[0])


def data_reference(obj, sym):
    _, _, sec, off, _ = obj.syms[sym]
    data = obj.section(sec)[off:]
    if not obj.relocations(sec):
        return data.decode()
    kind, index, add = obj.relocations(sec)[off]
    require(kind == 1, "location file reference")
    _, _, child, base, _ = obj.syms[index]
    length, line, col = struct.unpack_from("<QII", data, 8)
    start = base + add
    path = obj.section(child)[start:start+length].decode()
    return dict(path="/".join(path.split("/")[-2:]), line=line, column=col)


def extract(obj, sec, offset, size):
    require(offset == 0, "function offset")
    raw, _ = obj.body(sec, offset, size)
    fields, data = [], {}
    for p, (kind, s, add) in sorted(obj.relocations(sec).items()):
        r = dict(offset=p, kind=kind, width=4, symbol=labels(obj, s, kind), addend=add)
        if kind == 22:
            r["relaxation"] = "gottpoff-ie-le"
        if kind == 23:
            r["tls_offset"] = -0x460
        if kind == 2:
            data[str(p)] = data_reference(obj, s)
        fields.append(r)
    return raw, fields, data, obj.frame(sec, offset)


def build():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        # Resolve the packet's path dependencies before copying to a temporary build.
        base = Path("research/work-items/RE-002-i11389-rayon-owned-jobs").resolve()
        manifest = (HERE / "Cargo.toml").read_text(encoding="utf-8")
        manifest = re.sub(r'path = "(\.\./[^"]+)"',
                          lambda m: 'path = "' + str((base / m[1]).resolve()) + '"', manifest)
        (root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        (root / "Cargo.lock").write_bytes((HERE / "Cargo.lock").read_bytes())
        source = (HERE / "job.rs").read_text(encoding="utf-8")
        (root / "job.rs").write_text(source, encoding="utf-8")
        env = dict(os.environ, CARGO_HOME=str(root / "cargo"), CARGO_TARGET_DIR=str(root / "out"))
        subprocess.run(FLAGS, cwd=root, env=env, stdout=sys.stderr, check=True)
        return collect(root)


def collect(root):
    results = {}
    for f in (root / "out" / TARGET / "release/deps").glob("checkpool-*.checkpool.*.rcgu.o"):
        obj = Object(f.read_bytes())
        for names, sec, offset, size in obj.functions():
            if not any("StackJob" in n and "job..Job$GT$7execute" in n for n in names):
                continue
            symbols = [obj.symbol(s) for _, s, _ in obj.relocations(sec).values()]
            cross = any("wake_specific_thread" in s for s in symbols)
            for k in (0, 1, 8):
                if k == 8 and not cross:
                    continue
                if not any(f"2m{k}5work{k}" in s for s in symbols):
                    continue
                key = k, cross
                require(key not in results, "unique job")
                results[key] = extract(obj, sec, offset, size)
    require(set(results) == {(0, False), (0, True), (1, False), (1, True), (8, True)}, "examples")
    return results
