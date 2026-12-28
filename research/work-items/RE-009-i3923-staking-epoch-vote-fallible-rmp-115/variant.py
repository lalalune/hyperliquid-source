#!/usr/bin/env python3
"""Rebuild with changed replies.rs sources and report whether any EpochVote body matches 0x36908d0."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

VARIANTS = {
    "second timed caller passes a literal key (Stamp)": [
        ("struct Stamp(chrono::NaiveDateTime, &'static str);", "struct Stamp(chrono::NaiveDateTime);"),
        ("timed(s, self.1, &self.0)", "timed(s, \"Stamp\", &self.0)"),
    ],
    "no second timed caller": [
        ("    keep(rmp_serde::to_vec_named::<Stamp> as *const ());\n", ""),
    ],
}


def main():
    target = verify.Target()
    va = 0x36908D0
    for title, edits in VARIANTS.items():
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            shutil.copy(PACKET / "build.sh", src)
            text = (PACKET / "replies.rs").read_text(encoding="utf-8")
            for old, new in edits:
                if old not in text:
                    raise SystemExit("edit not applicable: " + old)
                text = text.replace(old, new)
            Path(src, "replies.rs").write_text(text, encoding="utf-8")
            run = subprocess.run(["bash", str(Path(src, "build.sh")), out], cwd=str(verify.ROOT), capture_output=True, text=True)
            if run.returncode:
                raise SystemExit(run.stderr[-3000:])
            sizes = []
            for p in sorted(Path(out, "epoch").glob("replies.*.rcgu.o")):
                if p.name.endswith(".rcgu.o.rcgu.o"):
                    continue
                for name, body, rels in verify.functions(p):
                    if "EpochVote" in name and "serialize" in name:
                        sizes.append((len(body), verify.equal(target, va, body, rels)))
        print("variant: %s" % title)
        for n, hit in sorted(sizes):
            print("  EpochVote::serialize %d bytes, %s" % (n, "matches 0x36908d0" if hit else "matches none"))


if __name__ == "__main__":
    main()
