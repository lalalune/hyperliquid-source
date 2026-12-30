"""Compile the 96-byte round-row specialization of the ABCI prune harness."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import unwind_compare_115 as uc


def change(s, before, after):
    if s.count(before) != 1:
        raise ValueError("source anchor: " + before)
    return s.replace(before, after)


def specialize(crate):
    lib = crate / "src/lib.rs"
    src = change(lib.read_text(encoding="utf-8"), "pub votes: L1Map<u64, Votes>,\n    pub share: Share,\n    pub second_fraction",
                 "pub votes: L1Map<u64, RoundVotes>,\n    pub share: Share,\n    pub second_fraction")
    lib.write_text(src + """
pub type Claim = (Hash, u64, u64);
#[repr(C)]
pub struct RoundVotes {
    pub agreed: Result<Claim, ()>,
    pub by_claim: L1Map<Claim, Voters>,
}
""", encoding="utf-8")
    tr = crate / "src/tracker.rs"
    src = change(tr.read_text(encoding="utf-8"), "fn voters(votes: &Votes, claim: &Hash)",
                 "fn voters(votes: &RoundVotes, claim: &Claim)")
    src = change(src, "tracker: &VoteTracker2, votes: Votes,", "tracker: &VoteTracker2, votes: RoundVotes,")
    src = change(src, "fn mk_votes(agreed: Result<Hash, ()>, signers: &[Address]) -> Votes {",
                 "fn mk_votes(agreed: Result<Claim, ()>, signers: &[Address]) -> RoundVotes {")
    src = change(src, "        Votes {\n            by_claim:", "        RoundVotes {\n            by_claim:")
    src = change(src, "let h1 = [0x11u8; 32];", """let h1 = ([0x11u8; 32], 3, 4);
        assert_eq!(std::mem::size_of::<(u64, RoundVotes)>(), 96);""")
    tr.write_text(src, encoding="utf-8")


def excerpt(obj, sec, pos, size):
    body, _ = obj.body(sec, pos, size)
    fields = []
    for off, (kind, index, add) in sorted(obj.relocations(sec).items()):
        if pos <= off < pos + size:
            name, _, section, _, _ = obj.syms[index]
            symbol = obj.text(name) or obj.section_name(section)
            fields.append([off-pos, kind, add, re.sub(r"\.llvm\.\d+$", "", symbol)])
    frame = obj.frame(sec, pos)
    unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()
              if k in uc.FIELDS or k == "sites"}
    return body, fields, json.loads(json.dumps(unwind))


def compile_case(root, inline=None, tests=False):
    parent = root / "research/work-items/RE-009-node115-agy-abci-b1"
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        out = Path(tmp) / "target"
        crate = Path(tmp) / "crate"
        shutil.copytree(parent / "crate", crate)
        specialize(crate)
        flags = "-C llvm-args=-import-instr-limit=70 -C save-temps"
        if inline:
            flags += f" -Cllvm-args=-force-attribute={inline}:alwaysinline"
        env = dict(os.environ, CARGO_HOME=str(Path(tmp) / "home"), CARGO_TARGET_DIR=str(out),
                   CARGO_INCREMENTAL="0", RUSTFLAGS=flags)
        def cargo(action):
            subprocess.run(["cargo", "+1.95.0", action, "--release", "--bin", "vote_tracker",
                            "--offline", "--locked", "--manifest-path", str(crate / "Cargo.toml")],
                           check=True, env=env)
        cargo("build")
        matches = []
        for path in sorted((out / "release/deps").glob("vote_tracker-*.rcgu.o")):
            data = path.read_bytes()
            if not data.startswith(b"\x7fELF"):
                continue
            obj = uc.Object(data)
            for names, sec, pos, size in obj.functions():
                if any("tracker5prune" in name and "reify" not in name for name in names):
                    matches.append(excerpt(obj, sec, pos, size))
        result, = matches
        if tests:
            cargo("test")
        return result


def rebuild(root):
    body, refs, _ = compile_case(root)
    label, = [name for off, kind, _, name in refs if off == 0x60c and kind == 4
              and "map..BTreeMap" in name and "Drop$GT$4drop" in name]
    result = compile_case(root, label, tests=True)
    if result != compile_case(root, label):
        raise ValueError("clean builds disagree")
    return (*result, dict(size=len(body), sha256=sha256(body).hexdigest(), inline=label))
