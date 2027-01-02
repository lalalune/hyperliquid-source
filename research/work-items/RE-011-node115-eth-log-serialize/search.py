#!/usr/bin/env python3
"""Search builds behind the README table: rebuild the harness with other unit counts and company sizes.

  search.py UNITS:STEPS ...   e.g. search.py 1:0 5:150

For each pair, the crate gets codegen-units = UNITS and a company module of STEPS mixing steps
(0 removes it). Prints the size of the Log serializer and, when the size equals the
node 115 body, the number of differences outside relocation fields.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

SYMBOL = "alloy_rpc_types_eth3log"
VA = 0x299E070


def company(steps):
    lines = [
        "        a = a.wrapping_mul(%d).rotate_left(%d) ^ b;\n        b = b.wrapping_add(a >> %d);"
        % (2 * i + 3, i % 60 + 1, i % 50 + 1)
        for i in range(steps)
    ]
    head = "mod company {\n    #[inline(never)]\n    pub fn mix(mut a: u64, mut b: u64) -> u64 {\n"
    return head + "\n".join(lines) + "\n        a ^ b\n    }\n}\n"


def main():
    target = verify.Target()
    want = target.body(VA)
    work = os.environ.get("TMPDIR") or tempfile.gettempdir()
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        src, out = Path(tmp, "h"), Path(tmp, "t")
        shutil.copytree(verify.HARNESS, src)
        lib = (src / "src/main.rs").read_text()
        base = lib[: lib.index("// Build device")]
        for pair in sys.argv[1:]:
            units, steps = map(int, pair.split(":"))
            call = "    std::hint::black_box(company::mix(std::hint::black_box(3), 7));\n"
            text = base + company(steps) if steps else base.replace(call, "")
            (src / "src/main.rs").write_text(text)
            toml = (src / "Cargo.toml").read_text()
            toml = re.sub(r"codegen-units = \d+", "codegen-units = %d" % units, toml)
            (src / "Cargo.toml").write_text(toml)
            for p in sorted(Path(out, verify.TRIPLE, "release/deps").glob("ev-*")):
                p.unlink()
            env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0", RUSTFLAGS=verify.FLAGS)
            cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", verify.TRIPLE]
            subprocess.run(cmd, env=env, cwd=str(src), check=True, capture_output=True)
            for p in sorted(Path(out, verify.TRIPLE, "release/deps").glob("ev-*.rcgu.o")):
                for name, body, rels in verify.functions(p):
                    if SYMBOL in name and "Serialize" in name and len(body) > 300:
                        diff = "-"
                        if len(body) == len(want):
                            diff = len(verify.compare(body, want, rels)["non_relocation_difference_offsets"])
                        print("units %d steps %d: serializer %d bytes, differences %s"
                              % (units, steps, len(body), diff))


if __name__ == "__main__":
    main()
