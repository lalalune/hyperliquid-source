"""Compile the consensus specialization of the generic vote-insertion probe."""
import os
import json
import struct
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

import unwind_compare_115 as uc


def integrate(root, text, lib):
    """Use the map-insert and quorum probes in the same build as the caller."""
    items = root / "research/work-items"
    alt = (items / "RE-001-node115-alt-l1map-insert/src/l1_map.rs").read_text(encoding="utf-8")
    quorum = (items / "RE-008-node115-vote-quorum-variants/harness/src/lib.rs").read_text(encoding="utf-8")

    def span(source, start, end):
        i = source.index(start)
        return source[i:source.index(end, i)]

    for start, end in (
        ("    pub fn insert(&mut self, key: K, value: V)", "    /// Node #115 0x2dcd040"),
        ("    pub fn into_mut(self)", "    pub fn remove_entry(self)"),
        ("impl<'a, K: Ord, V> VacantEntry<'a, K, V> {", "impl<'a, K: Ord, V> Entry<'a, K, V> {"),
    ):
        lib = lib.replace(span(lib, start, end), span(alt, start, end), 1)
    anchor = "impl<'a, K: Ord, V> VacantEntry<'a, K, V> {"
    lib = lib.replace(anchor, span(alt, "/// The single bounds", anchor) + anchor, 1)
    lib = lib.replace("    #[inline]\n    fn next(", "    fn next(", 1)
    # Keep the opaque predicate in the upstream crate so its call goes through the GOT.
    lib += """
#[inline(never)]
pub fn weight(w: &L1Map<Address, u64>, s: &std::collections::BTreeSet<Address>) -> bool {
    std::hint::black_box((w, s)).1.len() > std::hint::black_box(w).len()
}
"""
    text = text.replace("    #[inline(never)]\n    fn reached(&self, _: &Share",
                        "    #[inline]\n    fn reached(&self, _: &Share", 1)
    text = text.replace("black_box((self, set)).1.len() > black_box(self).0.len()", "base::weight(&self.0, set)")
    for which in ("first", "second"):
        text = text.replace("self." + which + ".iter().map(|(k, _)| k.clone()).collect()",
                            "key_set(&self." + which + ")")
    text += """
fn key_set<K: Ord + Clone, V>(m: &L1Map<K, V>) -> BTreeSet<K> {
    m.iter().map(|(k, _)| k.clone()).collect()
}
"""
    text += span(quorum, "#[inline(never)]\npub fn use_addr_into_iter(", "#[inline(never)]\npub fn keep_fi1")
    text = text.replace("fn main() {", """fn main() {
    black_box((use_addr_into_iter as *const (), use_addr_into_iter2 as *const ()));""", 1)
    return text, lib


def adapt(cwd, sibling, control, root):
    replace = sibling["replace"]
    app, base = cwd / "src/main.rs", cwd / "base/src/lib.rs"
    text, lib = sibling["traversal"](app.read_text(encoding="utf-8"), base.read_text(encoding="utf-8"), False)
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
    if control in ("borrow", "replace", "paired", "entries"):
        text = replace(text, "signer, key.clone(), digest.clone(), value, qa, qb",
                       "signer, key.clone(), digest.clone(), &digest, value, qa, qb")
        text = replace(text, "        k: K,\n        d: D,",
                       "        height: K,\n        d: D,\n        claim: &D,")
        text = replace(text, "        let known = match signer.clone()",
                       "        let k = height.clone();\n        let known = match signer.clone()")
        text = replace(text, "record.votes.entry(d.clone())", "record.votes.entry(claim.clone())")
    if control in ("replace", "paired", "entries"):
        text = replace(text, """            if r.is_some() {
                if let Some(_old) = std::mem::replace(&mut result, r) {""",
                       """            if let Some(win) = r {
                if let Some(_old) = result.replace(win) {""")
    if control in ("paired", "entries"):
        text = replace(text, """        match s {
            Signer::First(a) => self.first.contains_key(a),
            Signer::Second(b) => self.second.contains_key(b),
        }""", """        let pairs = (&self.first, &self.second);
        match s {
            Signer::First(a) => pairs.0.contains_key(a),
            Signer::Second(b) => pairs.1.contains_key(b),
        }""")
    if control in ("paired", "replace"):
        text, lib = integrate(root, text, lib)
    app.write_text(text, encoding="utf-8")
    base.write_text(lib, encoding="utf-8")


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
        adapt(cwd, sibling, "paired" if control == "iterators" else control, root)
        flags = "-C save-temps -C symbol-mangling-version=v0"
        for name in trees:
            flags += f" -Cllvm-args=-force-attribute={name}:noinline"
        if control == "iterators":
            flags += " -Ccodegen-units=4"
        out = Path(tmp) / "out"
        env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=flags,
                   CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                       cwd=cwd, env=env, check=True)
        definitions = {}
        units = []
        for path in sorted((out / "release/deps").glob("signature_pair_probe*.o")):
            obj = uc.Object(path.read_bytes())
            units.append(obj)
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
        if control == "iterators":
            found = []
            for name in trees:
                definition, = definitions[name]
                obj, section, pos, length = definition
                raw, refs = extract(*definition)
                frame = obj.frame(section, pos)
                unwind = pack(frame)
                locations = []
                for off, (kind, symbol, add) in sorted(obj.relocations(section).items()):
                    if not pos <= off < pos + length or kind != 2:
                        continue
                    here = obj
                    label, _, sec, start, _ = here.syms[symbol]
                    if not sec:
                        label = obj.text(label)
                        choices = [(unit, sh, at) for unit in units
                                   for text, _, sh, at, _ in unit.syms if sh and unit.text(text) == label]
                        (here, sec, start), = choices
                    length2, line, column = struct.unpack_from("<QII", here.section(sec), start+8)
                    typ, index, offset = here.relocations(sec)[start]
                    if typ != 1 or add != -4:
                        raise ValueError("location relocation")
                    _, _, file_sec, begin, _ = here.syms[index]
                    begin += offset
                    path = here.section(file_sec)[begin:begin+length2].decode()
                    locations.append([off-pos, Path(path).name, line, column])
                found.append(dict(name=name, body=raw.hex(), fields=refs, locations=locations, unwind=unwind))
            return body, fields, found
        if control in ("paired", "replace"):
            obj, section, pos, _ = driver
            frame = obj.frame(section, pos)
            unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()
                      if k in uc.FIELDS or k == "sites"}
            children = {}
            for _, kind, _, label in fields:
                if kind != 4 or label == "_Unwind_Resume":
                    continue
                name = label.removeprefix(".text.")
                choices = definitions.get(name, [])
                if label.startswith(".text."):
                    choices = [d for d in choices if d[0] is obj]
                for definition in choices:
                    raw, refs = extract(*definition)
                    value = [raw.hex(), refs]
                    if children.setdefault(label, value) != value:
                        raise ValueError("helper definitions disagree")
            locations = {}
            for at, (kind, symbol, add) in obj.relocations(section).items():
                if kind != 2 or not pos <= at < pos + len(body):
                    continue
                here = obj
                name, _, sec, start, _ = here.syms[symbol]
                if not sec:
                    name = obj.text(name)
                    choices = [(unit, sh, at) for unit in units
                               for text, _, sh, at, _ in unit.syms if sh and unit.text(text) == name]
                    here, sec, start = choices[0]
                    if len(choices) != 1:
                        raise ValueError("ambiguous Location")
                length, line, column = struct.unpack_from("<QII", here.section(sec), start+8)
                typ, index, offset = here.relocations(sec)[start]
                if typ != 1 or add != -4:
                    raise ValueError("location relocation")
                _, _, file_sec, begin, _ = here.syms[index]
                begin += offset
                path = here.section(file_sec)[begin:begin+length].decode()
                locations[str(at-pos)] = [Path(path).name, line, column]
            return body, fields, json.loads(json.dumps(unwind)), children, locations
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

def rebuild_match(root):
    baseline, trees = compile_case(root, control="paired")
    main = compile_case(root, trees, "paired")
    if main != compile_case(root, trees, "paired"):
        raise ValueError("paired-map builds disagree")
    other, refs, frame, _, _ = compile_case(root, trees, "replace")
    if refs != main[1] or frame != main[2]:
        raise ValueError("field or unwind drift in control")
    return (*main, other, baseline, trees)


def pack(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()
            if k in uc.FIELDS or k == "sites"}


def entries(root):
    sibling = runpy.run_path(str(root / "research/work-items/RE-001-i3914-digest-vote-pair-115/build.py"))
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        cwd = Path(tmp) / "harness"
        shutil.copytree(sibling["SOURCE"], cwd)
        adapt(cwd, sibling, "entries", root)
        main = cwd / "src/main.rs"
        main.write_text(main.read_text(encoding="utf-8").split("fn main() {")[0] +
                        Path(__file__).with_name("entry.rs").read_text(encoding="utf-8"), encoding="utf-8")
        rust = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3",
                "-Coverflow-checks=on", "-Csymbol-mangling-version=v0"]
        subprocess.run(rust + ["--crate-name=base", "--edition=2024", "--crate-type=lib",
                               "base/src/lib.rs", "--out-dir", tmp], cwd=cwd, check=True)
        subprocess.run(rust + ["--crate-name=signature_pair_probe", "--edition=2021",
                               "--crate-type=lib", "-Ccodegen-units=1", "-Clto=off",
                               "-Crelocation-model=pie", "--emit=obj", "--out-dir", tmp,
                               "--extern", "base=" + str(Path(tmp) / "libbase.rlib"), "src/main.rs"],
                       cwd=cwd, check=True)
        obj = uc.Object((Path(tmp) / "signature_pair_probe.o").read_bytes())
        result = []
        for names, sec, pos, size in obj.functions():
            for name in names:
                if all(token in name for token in ("10or_default", "5Claim", "7Address", "9Signature")):
                    raw, fields = extract(obj, sec, pos, size)
                    frame = obj.frame(sec, pos)
                    data = []
                    for at, kind, add, _ in fields:
                        if kind != 2:
                            continue
                        _, index, _ = obj.relocations(sec)[pos+at]
                        _, _, sh, begin, _ = obj.syms[index]
                        if len(data) == 0:
                            data.append(obj.section(sh)[begin:begin+20].decode())
                        else:
                            n, line, col = struct.unpack_from("<QII", obj.section(sh), begin+8)
                            typ, sym, offset = obj.relocations(sh)[begin]
                            if typ != 1:
                                raise ValueError("file pointer")
                            _, _, file_sec, start, _ = obj.syms[sym]
                            start += offset
                            filename = obj.section(file_sec)[start:start+n].decode()
                            data.append([Path(filename).name, line, col])
                    result.append(dict(name=name, body=raw.hex(), fields=fields,
                                       data=data, unwind=pack(frame)))
        return sorted(result, key=lambda r: r["name"])
