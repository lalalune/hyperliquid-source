"""Build the exchange specialization of the global-vote tracker in temporary storage."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile

import unwind_compare_115 as uc


def replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError("source anchor " + old)
    return source.replace(old, new)


def specialize(root, cwd, order=True):
    items = root / "research/work-items"
    shutil.copytree(items / "RE-001-i3914-global-vote-add-5378220/harness", cwd)
    app, base = cwd / "src/main.rs", cwd / "base/src/lib.rs"
    if order:
        actions = (items / "RE-001-node115-alt-vote-ordering/src/action.rs").read_text()
        (cwd / "src/action.rs").write_text(replace(actions, "crate::l1_map::", "crate::vl1::"))
    text = replace(app.read_text(), "    pub fn vote_add(", "    #[no_mangle]\n    pub fn vote_add(")
    text = replace(text, """    ) -> Option<VoteGlobalAction> {
        t.add((), d, s, (), qa, qb).map(|w| w.digest)""",
                   """    ) -> Option<Won<Digest, Address, (), VoteGlobalAction>> {
        t.add((), d, s, (), qa, qb)""")
    text = replace(text, "signer, digest.clone(), key.clone(),", "signer, key.clone(), digest.clone(),")
    text = replace(text, "        d: D,\n        k: K,", "        k: K,\n        d: D,")
    text = replace(text, "pub fn count<", "#[inline(always)]\npub fn count<")
    text = replace(text, "        .map(|(_, r)| {", "        .map(|(_, r)| r)\n        .map(|r| {")
    text = replace(text, """.filter(|(d, _)| Some(*d) != done)
                .filter(|(_, v)| v.contains(signer))""",
                   ".filter(|(d,v)| done != Some(*d) && v.contains(signer))")
    app.write_text(text)
    base.write_text(replace(base.read_text(), "    fn sat_sum(self)", "    #[inline(always)]\n    fn sat_sum(self)"))
    # Share the ring bounds check, then use the tree-first vacant insertion.
    alt = (items / "RE-001-node115-alt-l1map-insert/src/l1_map.rs").read_text()
    inline = (items / "RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/entry.rs").read_text()
    def span(src, start, end):
        i = src.index(start)
        return src[i:src.index(end, i)]

    lib = base.read_text()
    start, end = "    pub fn into_mut(self)", "    pub fn remove_entry(self)"
    lib = replace(lib, span(lib, start, end), span(alt, start, end))
    vacant = "impl<'a, K: Ord, V> VacantEntry<'a, K, V> {"
    replacement = span(alt, "/// The single bounds", vacant)
    replacement += replace(inline[inline.index(vacant):], "OccupiedEntry::<K, V>::row_mut", "row_value")
    lib = replace(lib, span(lib, vacant, "impl<'a, K: Ord, V> Entry<'a, K, V> {"), replacement + "\n")
    base.write_text(replace(lib, "    #[inline]\n    fn next(", "    fn next("))


def clean(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def extract(obj, sec, pos, size):
    raw = obj.body(sec, pos, size)[0]
    fields = []
    for at, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        if pos <= at < pos+size:
            label, _, section, _, _ = obj.syms[sym]
            fields.append([at-pos, kind, add, clean(obj.text(label) or obj.section_name(section))])
    return [raw.hex(), fields]


def compile_case(root, order=True):
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        cwd, out = Path(tmp)/"harness", Path(tmp)/"out"
        specialize(root, cwd, order)
        env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
                   CARGO_HOME=str(Path(tmp)/"home"), CARGO_BUILD_JOBS="2",
                   RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                       cwd=cwd, env=env, check=True)
        functions = {}
        for path in sorted((out / "release/deps").glob("signature_pair_probe*.o")):
            obj = uc.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                for name in names:
                    functions.setdefault(clean(name), []).append((obj, sec, pos, size))
        wrapper, = functions["vote_add"]
        stub, refs = extract(*wrapper)
        [offset, kind, addend, symbol], = refs
        if stub != "e900000000" or (offset, kind, addend) != (1, 4, -4) or "E3add" not in symbol:
            raise ValueError("tracker wrapper")
        driver, = functions[symbol.removeprefix(".text.")]
        body, fields = extract(*driver)
        frame = driver[0].frame(driver[1], driver[2])
        helpers = {}
        for _, k, _, name in fields:
            if k != 4 or name == "_Unwind_Resume":
                continue
            candidates = functions[name.removeprefix(".text.")]
            if name.startswith(".text."):
                candidates = [row for row in candidates if row[0] is driver[0]]
            versions = [extract(*row) for row in candidates]
            if not versions or any(v != versions[0] for v in versions):
                raise ValueError("missing or inconsistent helper " + name)
            helpers[name] = versions[0]
        return dict(symbol=symbol, body=body, fields=fields, helpers=helpers,
                    sites=json.loads(json.dumps(frame["sites"])))
