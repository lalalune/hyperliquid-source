#!/usr/bin/env python3
"""Rebuild config/source variants of the forwarder drop harness and report, per variant,
which of the six node 115 windows stay relocation-qualified (Refs 3922). MIT."""
import shutil, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from byte_progress import compare  # noqa: E402


def cut_users(text, names):
    for n in names:
        a = text.index("    \x23[no_mangle]\n    \x23[inline(never)]\n    pub fn %s(" % n)
        b = text.index("    }\n", a) + len("    }\n")
        text = text[:a] + text[b:]
        lines = [l for l in text.split("\n") if ("md::%s(" % n) not in l]
        text = "\n".join(lines)
    return text


def bytes_1_12_2(h):
    t = (h / "Cargo.toml").read_text().replace("bytes = \"=1.11.1\"", "bytes = \"=1.12.2\"")
    (h / "Cargo.toml").write_text(t)
    lock = (h / "Cargo.lock").read_text()
    old = "name = \"bytes\"\nversion = \"1.11.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33\""
    new = "name = \"bytes\"\nversion = \"1.12.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c\""
    assert lock.count(old) == 1
    (h / "Cargo.lock").write_text(lock.replace(old, new))


VARIANTS = {
    "final": lambda h: None,
    "bytes_1_12_2": bytes_1_12_2,
    "default_cgus": lambda h: (h / "Cargo.toml").write_text((h / "Cargo.toml").read_text().replace("codegen-units = 256\n", "")),
    "no_headermap_users": lambda h: (h / "src/main.rs").write_text(cut_users((h / "src/main.rs").read_text(), ["u3", "u4"])),
    "no_extra_users": lambda h: (h / "src/main.rs").write_text(cut_users((h / "src/main.rs").read_text(), ["u1", "u2", "u3", "u4"])),
}


def run(name):
    data = verify.BINARY.read_bytes()
    secs = verify.sections(data)
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp) / "harness"
        shutil.copytree(PACKET / "harness", h, ignore=shutil.ignore_patterns("target"))
        VARIANTS[name](h)
        found = verify.build(h)
    out = []
    for start, end, key, typ, callers, note in verify.WINDOWS:
        hits = found.get(key, [])
        local = [(c, r) for a, c, r in hits if a]
        distinct = {(bytes(c), str(r)) for a, c, r in hits}
        if len(local) == 1:
            code, rels = local[0]
        elif not local and len(distinct) == 1:
            code, rels = hits[0][1], hits[0][2]
        else:
            out.append("%s:%s" % (hex(start), "missing" if not hits else "ambiguous"))
            continue
        tgt = verify.va_bytes(data, secs, start, end - start)
        rd = [dict(offset=r[0], type=r[1], addend=r[2], width=4) for r in rels]
        ok = len(code) == len(tgt) and compare(code, tgt, rd)["relocation_qualified"]
        out.append("%s:%dB%s" % (hex(start), len(code), "=ok" if ok else "!=%dB" % len(tgt)))
    print("variant %-19s %s" % (name, " ".join(out)))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)
