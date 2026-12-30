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
        actions = (items / "RE-001-node115-alt-vote-ordering/src/action.rs").read_text(encoding="utf-8")
        (cwd / "src/action.rs").write_text(replace(actions, "crate::l1_map::", "crate::vl1::"), encoding="utf-8")
    text = replace(app.read_text(encoding="utf-8"), "    pub fn vote_add(", "    #[no_mangle]\n    pub fn vote_add(")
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
    app.write_text(text, encoding="utf-8")
    base.write_text(replace(base.read_text(encoding="utf-8"), "    fn sat_sum(self)", "    #[inline(always)]\n    fn sat_sum(self)"), encoding="utf-8")
    # Share the ring bounds check, then use the tree-first vacant insertion.
    alt = (items / "RE-001-node115-alt-l1map-insert/src/l1_map.rs").read_text(encoding="utf-8")
    inline = (items / "RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/entry.rs").read_text(encoding="utf-8")
    def span(src, start, end):
        i = src.index(start)
        return src[i:src.index(end, i)]

    lib = base.read_text(encoding="utf-8")
    start, end = "    pub fn into_mut(self)", "    pub fn remove_entry(self)"
    lib = replace(lib, span(lib, start, end), span(alt, start, end))
    vacant = "impl<'a, K: Ord, V> VacantEntry<'a, K, V> {"
    replacement = span(alt, "/// The single bounds", vacant)
    replacement += replace(inline[inline.index(vacant):], "OccupiedEntry::<K, V>::row_mut", "row_value")
    lib = replace(lib, span(lib, vacant, "impl<'a, K: Ord, V> Entry<'a, K, V> {"), replacement + "\n")
    base.write_text(replace(lib, "    #[inline]\n    fn next(", "    fn next("), encoding="utf-8")
    # As observed at 0x24c7fe2, the closure passes the query first.
    lib = base.read_text(encoding="utf-8")
    member = span(lib, "    pub fn contains_key(", "    pub fn get_mut(")
    insert = span(lib, "    pub fn entry(", "\n}")
    search = replace(member, "pub fn contains_key", "pub fn contains_vote")
    search = replace(search, "|(k, _)| k.cmp(key)", "move |(k, _)| search_cmp(key, k)")
    entry = replace(insert, "pub fn entry", "pub fn vote_entry")
    entry = replace(entry, "|(k, _)| k.cmp(&key)", "|(k, _)| search_cmp(&key, k)")
    lib = replace(lib, member, search + member)
    lib = replace(lib, insert, entry + "\n" + insert)
    base.write_text(lib + """
#[inline(never)]
fn search_cmp<K: Ord>(query: &K, stored: &K) -> std::cmp::Ordering {
    stored.cmp(query)
}
""", encoding="utf-8")
    text = app.read_text(encoding="utf-8")
    if text.count(".votes.contains_key(") != 2:
        raise ValueError("proposal search sites")
    text = text.replace(".votes.contains_key(", ".votes.contains_vote(")
    app.write_text(replace(text, ".votes.entry(", ".votes.vote_entry("), encoding="utf-8")
    # A local, out-of-line boundary gives a direct call for the first rule.
    # The second is still an upstream crate call through the GOT.
    quorum = (items / "RE-008-node115-vote-quorum-variants/harness/src/lib.rs").read_text(encoding="utf-8")
    rule = span(quorum, "pub fn sets_has_quorum(", "\n}").replace("sets: &Sets", "sets: &[u64; 12]")
    rule = replace(rule, "sets.head[0]", "sets[0]")
    text = replace(app.read_text(encoding="utf-8"), "base::stake_quorum(", "sets_has_quorum(")
    text += "\n#[no_mangle]\n#[inline(never)]\n" + rule + "\n}\n"
    for which in ("first", "second"):
        text = replace(text, f"self.{which}.iter().map(|(k, _)| k.clone()).collect()", f"key_set(&self.{which})")
    app.write_text(text + """
#[inline(always)]
fn key_set<K: Ord + Clone, V>(m: &L1Map<K, V>) -> BTreeSet<K> {
    m.iter().map(|(k, _)| k.clone()).collect()
}
""", encoding="utf-8")
    # Keep indexed borrowing on standalone map insert, but use expect on
    # the occupied default path, matching the integrated map implementation.
    lib = base.read_text(encoding="utf-8")
    original = (items / "RE-001-i3914-global-vote-add-5378220/harness/base/src/lib.rs").read_text(encoding="utf-8")
    start, end = "    pub fn into_mut(self)", "    pub fn remove_entry(self)"
    method = span(original, start, end).replace("pub fn into_mut", "fn default_mut")
    lib = replace(lib, start, method + "    #[inline(always)]\n" + start)
    lib = replace(lib, "            Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut(),", """            Self::Vacant(entry) => {
                let v = V::default();
                let occ = match entry {
                    VacantEntry::Small { map, idx, key } => {
                        map.insert(idx, (key, v));
                        OccupiedEntry::Small { map, idx }
                    }
                    VacantEntry::Large(e) => OccupiedEntry::Large(e.insert_entry(v)),
                };
                occ.default_mut()
            }""")
    original_default = span(lib, "    pub fn or_default(", "    /// Compute a value")
    lib = replace(lib, original_default, replace(original_default, "entry.into_mut()", "entry.default_mut()"))
    base.write_text(lib, encoding="utf-8")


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



def data_records(driver, objects):
    """Read the PC32 Location constants from the actual caller and its imports."""
    obj, section, start, size = driver
    records = {}
    for pos, (kind, sym, addend) in obj.relocations(section).items():
        if kind != 2 or not start <= pos < start+size:
            continue
        label, _, idx, at, _ = obj.syms[sym]
        name = obj.text(label)
        key = clean(name or obj.section_name(idx))
        unit = obj
        if not idx:
            # Resolve with the full ThinLTO name before stripping any suffix.
            (unit, idx, at), = [(o, sec, value) for o in objects
                                for n, k, sec, value, length in o.syms
                                if k == 1 and sec and length == 24 and o.text(n) == name]
        if addend != -4 or not unit.section_name(idx).startswith(".data.rel.ro"):
            raise ValueError("Location section")
        data = unit.section(idx)[at:at+24]
        if len(data) != 24 or data[:8] != bytes(8):
            raise ValueError("Location length or pointer")
        [(pointer, (rel, symbol, offset))] = [(p, r) for p, r in unit.relocations(idx).items()
                                             if at <= p < at+24]
        _, _, pool, base, _ = unit.syms[symbol]
        begin = base + offset
        end = begin + int.from_bytes(data[8:16], "little")
        if (pointer != at or rel != 1 or not unit.section_name(pool).startswith(".rodata")
                or not 0 <= begin < end <= len(unit.section(pool))):
            raise ValueError("Location path relocation")
        row = [data.hex(), unit.section(pool)[begin:end].decode()]
        if records.setdefault(key, row) != row:
            raise ValueError("ambiguous Location label")
    return records


def compile_case(root, order=True, outline=None, *, evidence=None):
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        cwd, out = Path(tmp)/"harness", Path(tmp)/"out"
        specialize(root, cwd, order)
        env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
                   CARGO_HOME=str(Path(tmp)/"home"), CARGO_BUILD_JOBS="2",
                   RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" + (" -Cllvm-args=-force-attribute=" + outline + ":noinline" if outline else ""))
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                       cwd=cwd, env=env, check=True)
        functions, objects = {}, []
        for path in sorted((out / "release/deps").glob("signature_pair_probe*.o")):
            obj = uc.Object(path.read_bytes())
            objects.append(obj)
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
        if evidence is not None:
            evidence["locations"] = data_records(driver, objects)
            evidence["frame"] = {k: v.hex() if isinstance(v, bytes) else v
                                 for k, v in frame.items() if k in uc.FIELDS or k == "sites"}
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
        search, = [n for n in helpers if "13contains_vote" in n]
        comparator, = {n for _, k, _, n in helpers[search][1] if k == 4}
        compare, = functions[comparator.removeprefix(".text.")]
        index, = [n for n in helpers if "5Votes" in n and "10vote_entry" in n]
        lookup, = {n for _, k, _, n in helpers[index][1] if k == 4 and "16binary_search_by" in n}
        entry_search, = functions[lookup.removeprefix(".text.")]
        nested = dict(comparator=extract(*compare), entry_search=extract(*entry_search))
        if outline:
            inner, *others = functions[outline]
            if any(extract(*o) != extract(*inner) for o in others):
                raise ValueError("inconsistent validator drop definitions")
            nested["validator_drop"] = extract(*inner)
        return dict(nested=nested, symbol=symbol, body=body, fields=fields, helpers=helpers,
                    sites=json.loads(json.dumps(frame["sites"])))
