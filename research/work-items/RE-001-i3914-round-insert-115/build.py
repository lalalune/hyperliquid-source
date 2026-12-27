"""Compile the consensus specialization of the generic vote-insertion probe."""
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

import unwind_compare_115 as uc


def adapt(cwd, sibling, control):
    replace = sibling["replace"]
    app, base = cwd / "src/main.rs", cwd / "base/src/lib.rs"
    text, lib = sibling["traversal"](app.read_text(), base.read_text(), False)
    text = replace(text, "    pub fn count<", "    #[inline(always)]\n    pub fn count<")
    lib = replace(lib, "    fn sat_sum(self)", "    #[inline(always)]\n    fn sat_sum(self)")
    text = replace(text, "type HashSignatures = Tracker<u64, Digest, Digest, Address, Signature, Share>;", """
type Claim = (Digest, u64, u64);
pub struct Roster(pub L1Map<Address, u64>);
impl Quorum<Address, Share> for Roster {
    fn has(&self, s: Address) -> bool { self.0.contains_key(&s) }

    // A call boundary only. No stake calculation is inferred here.
    #[inline(never)]
    fn reached(&self, _: &Share, set: &BTreeSet<Address>) -> bool {
        black_box((self, set)).1.len() > black_box(self).0.len()
    }
}
type HashSignatures = Tracker<u64, Claim, Address, Address, Signature, Share>;""")
    at = text.index("fn a537b870(")
    driver = text[at:]
    for old, new in [("d: Digest,", "d: Claim,"),
                     ("Signers<Digest, Address>", "Signers<Address, Address>"),
                     ("q: &base::Stakes", "q: &Roster"),
                     ("Agreed<Digest, Address, Signature, Digest>", "Agreed<Address, Address, Signature, Claim>")]:
        driver = replace(driver, old, new)
    text = text[:at] + driver
    if control != "tuple":
        text = replace(text, "type Claim = (Digest, u64, u64);", """#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
pub struct Claim((Digest, u64, u64));""")
    if control == "local":
        text = replace(text, "        let known = match signer.clone()",
                       "        let d = d.clone();\n        let known = match signer.clone()")
    if control == "borrow":
        text = replace(text, "signer, key.clone(), digest.clone(), value, qa, qb",
                       "signer, key.clone(), digest.clone(), &digest, value, qa, qb")
        text = replace(text, "        k: K,\n        d: D,",
                       "        height: K,\n        d: D,\n        claim: &D,")
        text = replace(text, "        let known = match signer.clone()",
                       "        let k = height.clone();\n        let known = match signer.clone()")
        text = replace(text, "record.votes.entry(d.clone())", "record.votes.entry(claim.clone())")
    app.write_text(text)
    base.write_text(lib)


def clean(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def extract(obj, section, pos, size):
    body, _ = obj.body(section, pos, size)
    fields = []
    for offset, (kind, index, addend) in sorted(obj.relocations(section).items()):
        if pos <= offset < pos+size:
            name, _, target, _, _ = obj.syms[index]
            symbol = obj.text(name) or obj.section_name(target)
            fields.append([offset-pos, kind, addend, clean(symbol)])
    return body, fields


def compile_case(root, trees=(), control="tuple"):
    sibling = runpy.run_path(str(root / "research/work-items/RE-001-i3914-digest-vote-pair-115/build.py"))
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        cwd = Path(tmp) / "harness"
        shutil.copytree(sibling["SOURCE"], cwd)
        adapt(cwd, sibling, control)
        flags = "-C save-temps -C symbol-mangling-version=v0"
        for name in trees:
            flags += f" -Cllvm-args=-force-attribute={name}:noinline"
        out = Path(tmp) / "out"
        env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=flags,
                   CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                       cwd=cwd, env=env, check=True)
        definitions = {}
        for path in sorted((out / "release/deps").glob("signature_pair_probe*.o")):
            obj = uc.Object(path.read_bytes())
            for names, section, pos, size in obj.functions():
                for name in names:
                    definitions.setdefault(clean(name), []).append((obj, section, pos, size))
        iters = sorted(n for n in definitions if all(k in n for k in
                       ("5btree3map", "4Iter", "7Address", "9Signature", "4next"))
                       and (("4Itery" in n and "6Record" in n) or "5Votes" in n))
        if len(iters) != 2:
            raise ValueError("iterator specializations")
        driver, = definitions["a537b870"]
        body, fields = extract(*driver)
        if not trees:
            return body, iters
        if control in ("local", "borrow"):
            frame = driver[0].frame(driver[1], driver[2])
            return body, fields, frame["sites"]
        helpers = {}
        for _, kind, _, label in fields:
            name = label.removeprefix(".text.")
            if kind == 4 and ("11search_tree" in name or "16binary_search_by" in name):
                choices = {extract(*d)[0] for d in definitions[name]}
                if len(choices) != 1:
                    raise ValueError("ambiguous helper")
                raw, refs = extract(*definitions[name][0])
                helpers[name] = dict(body=raw.hex(), fields=refs)
        drops = {}
        for _, kind, _, label in fields:
            name = label.removeprefix(".text.")
            if kind == 4 and "13drop_in_place" in name:
                definition, = [d for d in definitions[name] if d[0] is driver[0]]
                raw, refs = extract(*definition)
                drops[name] = dict(body=raw.hex(), fields=refs)
        import json
        frame = driver[0].frame(driver[1], driver[2])
        drops["sites"] = json.loads(json.dumps(frame["sites"]))
        return body, fields, helpers, drops


def rebuild(root):
    control, trees = compile_case(root)
    first = compile_case(root, trees)
    if first != compile_case(root, trees):
        raise ValueError("clean builds disagree")
    return (*first, control)


def rebuild_local(root, control="local"):
    _, trees = compile_case(root, control=control)
    first = compile_case(root, trees, control)
    if first != compile_case(root, trees, control):
        raise ValueError("local claim builds disagree")
    return first
