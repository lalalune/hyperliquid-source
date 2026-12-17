#!/usr/bin/env python3
"""Rebuild source variants of the 0x174c7b0 candidate and report size / match (Refs 3922)."""
import glob, shutil, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from census import object_functions  # noqa: E402
from byte_progress import compare  # noqa: E402
MOVE = "    let out = msg;\n"
VARIANTS = {
    "final": [],
    "no_move": [(MOVE, ""), ("    out\n}", "    msg\n}")],
    "promoted_const": [("let code: u32 = CODE;", "let code: &u32 = &CODE;")],
    "push_str": [("other => other.to_string(),", "other => { let mut s = String::new(); s.push_str(other.text()); s }")],
    "inline_strings": [("other => other.to_string(),", "ForwardErr::InvalidResponse => { let mut s = String::new(); s.push_str(\"Invalid transaction response.\"); s }\n        ForwardErr::UnableToSend => { let mut s = String::new(); s.push_str(\"Unable to send transaction.\"); s }")],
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
                    print("variant %-15s %4d B (target 375 B) relocation_qualified=%s" % (name, len(code), q))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)
