#!/usr/bin/env python3
"""Rebuild source variants of the ensure-orders gate and report how each differs from 0x2d1d600."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
sys.path.insert(0, str(ROOT / "tools"))
import verify
from byte_progress import compare

BASE = (PACKET / "ensure.rs").read_text()
CALL = "let _usdc = ctx.spot_user_state([u8::MAX; 20]).balance(0);"
VARIANTS = [
    ("shared BucketDecision field order, due declared last", BASE, True),
    ("user key as a promoted constant", BASE.replace(CALL, "let _usdc = user_state(&ctx.user_states, &[0xff; 20]).unwrap_or(&EMPTY_USER_STATE).balance(0);"), False),
    ("user and token keys bound with let for the whole body", BASE.replace(CALL, "let user = [u8::MAX; 20];\n        let token = 0;\n        let _usdc = user_state(&ctx.user_states, &user).unwrap_or(&EMPTY_USER_STATE).balances.get(&token, ring_search);"), False),
]


def main():
    target = verify.Target()
    want = target.body(0x2d1d600)
    with tempfile.TemporaryDirectory() as deps:
        env = dict(os.environ, CARGO_TARGET_DIR=deps, CARGO_INCREMENTAL="0")
        env.pop("RUSTFLAGS", None)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path",
                        str(PACKET / "harness/Cargo.toml")], env=env, cwd=str(ROOT), check=True, capture_output=True)
        for name, text, keep in VARIANTS:
            if text == BASE and not keep:
                raise SystemExit("variant did not change the source: " + name)
            with tempfile.TemporaryDirectory() as out:
                src = Path(out, "variant.rs")
                src.write_text(text)
                e = dict(env, ENSURE_RS=str(src))
                if keep:
                    e["KEEP_FIELD_ORDER"] = "1"
                subprocess.run(["bash", str(PACKET / "build.sh"), out + "/b", os.path.join(deps, "release/deps")],
                               env=e, cwd=str(ROOT), check=True, capture_output=True)
                for p in sorted(Path(out, "b").glob("ensure.*.rcgu.o")):
                    if p.name.endswith(".rcgu.o.rcgu.o"):
                        continue
                    for sym, body, rels in verify.functions(p):
                        if "ensure_orders17" not in sym:
                            continue
                        if len(body) != len(want):
                            print("variant: %s: %d bytes, target %d" % (name, len(body), len(want)))
                        else:
                            diff = compare(body, want, rels)["non_relocation_difference_offsets"]
                            print("variant: %s: %d bytes, %d bytes differ outside relocations" % (name, len(body), len(diff)))


if __name__ == "__main__":
    main()
