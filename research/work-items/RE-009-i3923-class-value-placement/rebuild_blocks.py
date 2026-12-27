"""Offline Linux rebuild of both apply_block objects and their placements."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

import block_link as link


def packages(lock):
    rows = tomllib.loads(lock.read_text())["package"]
    found = {}
    for p in rows:
        key = (p["name"], p["version"])
        link.check(key not in found, "duplicate package " + p["name"])
        found[key] = (p.get("source"), p.get("checksum"))
    return found


def stage(work):
    packet = work / "packet"
    harness = packet / "harness"
    shutil.copytree(link.SRC / "harness", harness)
    chrono = work / "chrono"
    shutil.copytree(link.ROOT / "src/node115-base/vendor/chrono-0.4.38", chrono)
    # Linux never builds this target dependency. Cargo still needs its index
    # metadata during resolution, even when the Android target is not selected.
    manifest = chrono / "Cargo.toml"
    text = manifest.read_text()
    start = text.index(r'[target."cfg(target_os = \"android\")".dependencies.android-tzdata]')
    end = text.index(r'[target."cfg(unix)".dependencies.iana-time-zone]', start)
    link.check(text.count('    "android-tzdata",') == 1, "chrono feature")
    manifest.write_text((text[:start] + text[end:]).replace('    "android-tzdata",\n', ''))
    with (harness / "Cargo.toml").open("a") as out:
        out.write('\n[patch.crates-io]\nchrono = {path = "../../chrono"}\n')
    expected = packages(harness / "Cargo.lock")
    expected.pop(("android-tzdata", "0.1.1"))
    expected["chrono", "0.4.38"] = (None, None)
    subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1",
                    "--filter-platform", "x86_64-unknown-linux-gnu"], cwd=harness,
                   stdout=subprocess.DEVNULL, check=True)
    link.check(expected == packages(harness / "Cargo.lock"), "unexpected package change")
    return packet


def canonical(name):
    return re.sub(r"17h[0-9a-f]{16}E|\.llvm\.\d+|(?<=anon\.)[0-9a-f]{32}", "", name)


def compare_fields(fresh, stored, forward, reverse):
    for f, s in zip(fresh, stored, strict=True):
        for key in ("offset", "kind", "addend", "data", "object", "table"):
            link.check((key in f) == (key in s) and f.get(key) == s.get(key),
                       "compiler field " + key)
        a, b = f["symbol"], s["symbol"]
        link.check(canonical(a) == canonical(b) and forward.setdefault(a, b) == b
                   and reverse.setdefault(b, a) == a, "symbol correspondence")


def rebuild(vendored):
    spec = importlib.util.spec_from_file_location("apply_block_source", link.SRC / "verify.py")
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    _, stored = source.load()
    (link.ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=link.ROOT / "work") as tmp:
        work = Path(tmp)
        if vendored:
            source.HERE = stage(work)
        compiled = source.rebuild("main", work / "target")
    forward, reverse, cases = {}, {}, []
    for (addr, size, _), old in zip(link.LAYOUTS, stored, strict=True):
        obj, = [obj for name, defs in compiled.items() if "11apply_block17h" in name
                for obj in defs if len(obj["body"]) == size]
        for key in ("body", "cfi", "augmentation", "lsda"):
            link.check(obj[key] == old[key], "compiler " + key)
        compare_fields(obj["rel"], old["rel"], forward, reverse)
        cases.append((addr, obj["body"], [(r["offset"], r["kind"], r["addend"], r["symbol"])
                                          for r in obj["rel"]]))
    image = link.uc.load_target()
    roles = link.anchors(image)
    output = bytearray()
    for index, (addr, raw, _) in enumerate(cases):
        peer, other, _ = cases[1-index]
        body, _ = link.predict(index, cases, image.body(peer, len(other)), roles)
        link.check(body == image.body(addr, len(raw)), "rebuilt placement")
        output.extend(body)
    link.check(output == (link.HERE / "blocks.bin").read_bytes(), "linked output")
    print("Rebuilt both block objects, unwind records, 226 fields and 12398 linked bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendored-chrono", action="store_true",
                        help="use the repository chrono source in a temporary Linux workspace")
    rebuild(parser.parse_args().vendored_chrono)
