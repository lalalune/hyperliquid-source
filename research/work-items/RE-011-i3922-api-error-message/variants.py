#!/usr/bin/env python3
"""Rebuild source variants of the 0x174c930 candidate and report size / match (Refs 3922)."""
import glob, shutil, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from census import object_functions  # noqa: E402
from byte_progress import compare  # noqa: E402
MOVE = "    let out = msg;\n    if code.is_some()"
VARIANTS = {
    "final": [],
    "no_move": [(MOVE, "    if code.is_some()"), ("    out\n}\nfn y_num", "    msg\n}\nfn y_num")],
    "text_helper": [("            E2::MissingRequestIp => f.write_str(\"Missing request IP\"),\n            E2::RateLimited => f.write_str(\"rate limited\"),\n", ""),
                    ("            E2::Y(i) => write!(f, \"{}\", i),\n", "            E2::Y(i) => write!(f, \"{}\", i),\n            other => f.write_str(match other { E2::MissingRequestIp => \"Missing request IP\", _ => \"rate limited\" }),\n")],
    "explicit_codes": [("                mylib::Inner2::X(_) => None,\n                other => Some(y_num(other)),", "                mylib::Inner2::C => Some(40001),\n                mylib::Inner2::D => Some(40003),\n                mylib::Inner2::E => Some(40004),\n                _ => None,")],
}


def run(name):
    data = verify.BINARY.read_bytes()
    tgt = verify.va_bytes(data, verify.sections(data), verify.START, verify.END - verify.START)
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp) / "harness"
        shutil.copytree(PACKET / "harness", h)
        src = h / "mybin" / "src" / "main.rs"
        text = src.read_text()
        for old, new in VARIANTS[name]:
            assert text.count(old) == 1, (name, old)
            text = text.replace(old, new)
        src.write_text(text)
        env = dict(verify.os.environ, CARGO_TARGET_DIR=tmp + "/t")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "-q", "-p", "mybin", "--release", "--bin", "mybin",
                        "--", "-C", "save-temps"], cwd=h, env=env, check=True)
        for o in sorted(glob.glob(tmp + "/t/release/deps/mybin-*.rcgu.o")):
            for syms, code, rels in object_functions(Path(o).read_bytes()):
                if syms and syms[0] == verify.SYMBOL:
                    rd = [{"offset": r[0], "type": r[1], "addend": r[2], "width": 4} for r in rels]
                    q = len(code) == len(tgt) and compare(code, tgt, rd)["relocation_qualified"]
                    print("variant %-15s %4d B (target 653 B) relocation_qualified=%s" % (name, len(code), q))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)
