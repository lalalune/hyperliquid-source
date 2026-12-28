"""Build #3914's typed tracker and a separate iterator instantiation. Never run the outputs."""
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
EX = HERE.parent / "RE-001-i3914-exchange-vote-115"
T = runpy.run_path(str(EX / "typed.py"))
B = T["B"]
ROOT = HERE.parents[2]
ENTRY = HERE.parent / "RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/entry.rs"


def split_entries(path):
    # Keep the two VecDeque index sites at their existing source positions.
    entry = ENTRY.read_text(encoding="utf-8")
    prefix = entry[:entry.index("impl<'a, K: Ord, V> OccupiedEntry")]
    prefix = prefix.replace("    fn row", "    pub(super) fn row")
    new = path.parent / "l1_map/entry.rs"
    new.parent.mkdir()
    new.write_text(prefix, encoding="utf-8")
    base = path.read_text(encoding="utf-8")
    left = base.index("/// Entry view into")
    right = base.index("impl<K: Ord, V> L1Map", left)
    base = (base[:left] + '#[path = "l1_map/entry.rs"] mod entry;\n'
            'pub use entry::{Entry, VacantEntry, OccupiedEntry};\n' + base[right:])
    base = base[:base.index("    pub fn or_insert(")] + base[base.index("    pub fn or_default("):]
    base = base[:base.index("    /// Compute a value")] + base[base.index("\n}", base.index("    /// Compute a value")):]
    base = B["replace"](base, "&mut map[*idx].1", "Self::row_mut(map, *idx)")
    path.write_text(B["replace"](base, '&map.get(*idx).expect("Out of bounds access").1',
                                'Self::row(map, *idx)'), encoding="utf-8")


def compile_objects(out):
    cwd = out / "harness"
    B["specialize"](ROOT, cwd)
    control = T["insertion"](cwd, out)
    base = cwd / "base/src/lib.rs"
    split_entries(base)
    main = cwd / "src/main.rs"
    text = main.read_text(encoding="utf-8")
    main.write_text(B["replace"](text, "fn main() {", "pub fn main() {"), encoding="utf-8")
    (cwd / "driver.rs").write_text("fn main() { signature_pair_probe::main() }\n", encoding="utf-8")

    def rust(edition, *args):
        subprocess.run(["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu",
                        "--edition=" + str(edition), "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Csymbol-mangling-version=v0", "-Awarnings", *args], cwd=cwd, check=True)

    flags = ["-Cembed-bitcode=yes", "-Crelocation-model=pic", "-Ccodegen-units=16"]
    for krate, folder in (("base", "base"), ("base_types", "base-types")):
        rust(2024, "--crate-type=rlib", "--crate-name=" + krate, *flags, folder + "/src/lib.rs")
    rust(2021, "--crate-name=signature_pair_probe", "--crate-type=rlib", *flags,
         "--extern", "base=libbase.rlib", "--extern", "base_types=libbase_types.rlib", "src/main.rs")
    rust(2021, "-Clinker=true", "--emit=obj,link", "-Clto=thin", "-Csave-temps", *flags,
         "--extern", "signature_pair_probe=libsignature_pair_probe.rlib", "-Ldependency=.", "driver.rs")
    tracker = sorted(cwd.glob("driver.signature_pair_probe*.o"))

    # Retain both ends of the digest iterator in a smaller program.
    alloc = text[text.index("use std::alloc"):text.index("pub mod signer")]
    (cwd / "iter.rs").write_text("use base::{Digest, L1Map};\n" + alloc + (HERE / "iter.rs").read_text(encoding="utf-8"), encoding="utf-8")
    rust(2024, "--crate-type=rlib", "--crate-name=base", "-Ccodegen-units=1", "base/src/lib.rs")
    rust(2021, "-Clinker=true", "--emit=obj", "--crate-name=signature_pair_probe",
         "-Clto=thin", "-Ccodegen-units=3", "--extern", "base=libbase.rlib", "iter.rs")
    return control, tracker, sorted(cwd.glob("signature_pair_probe.signature_pair_probe*.o"))


def data(unit, units, sec, at):
    _, sym, addend = unit.relocations(sec)[at]
    key, _, idx, start, length = unit.syms[sym]
    if not idx:
        label = unit.text(key)
        (unit, idx, start, length), = [
            (obj, s, o, n) for obj in units for k, _, s, o, n in obj.syms
            if s and obj.text(k) == label
        ]
    name = unit.section_name(idx)
    if not length:
        T["require"](start == 0, "anonymous constant offset")
        length = len(unit.section(idx))
    T["require"](name.startswith(".rodata") and addend == -4 and 0 < length <= 256, "data extent")
    return unit.section(idx)[start:start+length].hex()


def extract(paths, wanted):
    units = [T["uc"].Object(path.read_bytes()) for path in paths]
    rows = {}
    for obj in units:
        for names, sec, pos, size in obj.functions():
            for name in names:
                addr = wanted.get(T["signature"](B["clean"](name)))
                if not addr:
                    continue
                body, fields = B["extract"](obj, sec, pos, size)
                constants = {}
                for off, kind, _, label in fields:
                    if kind != 2:
                        continue
                    if (addr, off) in ((T["DIGEST"], 943), (0x26D7CF0, 263), (0x24C06D0, 232), (0x24C06D0, 231)):
                        constants[label] = data(obj, units, sec, pos+off)
                    else:
                        constants.update(B["data_records"]((obj, sec, pos+off, 4), units))
                T["require"](hex(addr) not in rows, "ambiguous body")
                rows[hex(addr)] = dict(name=B["clean"](name), body=body, fields=fields,
                                       unwind=T["pack"](obj.frame(sec, pos)), data=constants)
    T["require"](len(rows) == len(wanted), "missing body")
    return rows


def names():
    import json
    parent = json.loads((EX / "typed.json").read_bytes())[-1]
    symbols = [parent["name"]] + [s.removeprefix(".text.") for _, k, _, s in parent["fields"]
                                  if k == 4 and s != "_Unwind_Resume"]
    return {T["signature"](name): addr for name, addr in
            zip(symbols, (T["DIGEST"], *T["CHILDREN"]), strict=True)}


def build():
    import tempfile
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        control, tracker, iterator = compile_objects(Path(tmp))
        wanted = names()
        single = {k: v for k, v in wanted.items() if v == 0x244BE40}
        return dict(tracker=extract(tracker, wanted), iterator=extract(iterator, single),
                    control=extract(control, {k: v for k, v in wanted.items()
                                              if v in (0x244BE40, 0x23B5550, 0x24C06D0)}))
