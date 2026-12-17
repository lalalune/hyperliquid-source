#!/usr/bin/env python3
"""Negative controls: rebuild a scratch copy with one change each and compare with node #115 0x4523b40
(is_berlin_active_at_block). Usage: controls.py SCRATCH_DIR. The packet sources are never modified. MIT."""
import os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import match  # noqa: E402

MAP = "BTreeMap<&'static str, Option<ForkCondition>>"
LOOKUP = "self.spec.forks.get(fork.name()).copied().flatten().unwrap_or_default()"
INSERT = "Some(ForkCondition::Block(1))"
CONTROLS = [
    ("unmodified", []),
    ("plain-condition-map", [(MAP, "BTreeMap<&'static str, ForkCondition>"),
                             (LOOKUP, "self.spec.forks.get(fork.name()).copied().unwrap_or_default()"),
                             (INSERT, "ForkCondition::Block(1)")]),
    ("plain-map-is-some-and", [(MAP, "BTreeMap<&'static str, ForkCondition>"),
                               (LOOKUP, "self.spec.forks.get(fork.name()).copied().unwrap_or_default()\n    }\n"
                                "    fn is_ethereum_fork_active_at_block(&self, fork: EthereumHardfork, block_number: u64) -> bool {\n"
                                "        self.spec.forks.get(fork.name()).is_some_and(|c| c.active_at_block(block_number))"),
                               (INSERT, "ForkCondition::Block(1)")]),
]


def main():
    scratch = os.path.abspath(sys.argv[1])
    ws, out = os.path.join(scratch, "ws"), os.path.join(scratch, "target")
    data = open(match.TARGET, "rb").read()
    text = next(s for s in match.sections(data) if s["name"] == ".text")
    name, pat, start, end = match.FUNCS[0]
    tgt = data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
    for cname, edits in CONTROLS:
        shutil.rmtree(ws, ignore_errors=True)
        os.makedirs(os.path.join(ws, "src"))
        for f in ("build.sh", "Cargo.lock", "Cargo.toml", "src/main.rs"):
            shutil.copy(os.path.join(HERE, f), os.path.join(ws, f))
        p = os.path.join(ws, "src/main.rs")
        s = open(p).read()
        for old, new in edits:
            assert s.count(old) == 1, (cname, old)
            s = s.replace(old, new)
        open(p, "w").write(s)
        deps = subprocess.run(["bash", os.path.join(ws, "build.sh"), out], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()
        c = [(match.unmasked_equal(b, tgt, r), len(b)) for n, b, r in match.objects(deps) if pat in n]
        print("control %s: target %d B, rebuilt sizes %s, match %s"
              % (cname, len(tgt), sorted(set(x[1] for x in c)), any(x[0] for x in c)))


if __name__ == "__main__":
    main()
