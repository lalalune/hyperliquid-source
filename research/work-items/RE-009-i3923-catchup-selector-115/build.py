"""Build a compact catch-up selector from the two prior Rust probes. Never execute it."""
from pathlib import Path
import hashlib
import io
import re
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
SELECTOR = ITEMS / "RE-009-node115-abci-end-root/probe"
HISTORY = ITEMS / "RE-009-node115-abci-end-block-history/probe/hist.rs"
MAP = ROOT / "src/node115-base/src/l1_map.rs"
RUST = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
        "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError("source anchor " + old)
    return text.replace(old, new)


def expanded_history(hist, raw, linked, keep):
    hist = replace(hist, "#[inline(never)]\n    pub fn record(", "#[inline(always)]\n    pub fn record<const N: usize>(")
    hist = replace(hist, "impl<D> History<D> {", """
#[inline(never)]
fn step<'a,D>(items: &mut Iter<'a,u64,D>) -> Option<(&'a u64,&'a D)> { items.next_back() }
impl<D> History<D> {""")
    hist = replace(hist, "    fn next_back(", "    #[inline(always)]\n    fn next_back(")
    steps = ["let mut it = self.0.iter();"]
    for i in range(keep):
        if i < min(raw, linked):
            op = "it.next_back()"
        elif i >= max(raw, linked):
            op = "step(&mut it)"
        else:
            op = f"if N=={max(raw, linked)} {{it.next_back()}} else {{step(&mut it)}}"
        binding = "k" if i == keep - 1 else "_"
        steps.append("let " + binding + " = match " + op + " { Some((k,_)) => *k, None => return };")
    hist = replace(hist, "let k = match self.0.iter().rev().nth(49) { Some((k, _)) => *k, None => return };",
                   "\n".join(steps))
    return hist


def sources(raw=5, linked=4, keep=50, inline=True, optional=True, natural=False):
    """Project the observed history split. The counts are inputs, not inferred from compilation."""
    base = (SELECTOR / "end_root.rs").read_text(encoding="utf-8")
    base = replace(base, "    black_box(selector::<0xb70>(unsafe { get_b() }, expanded_summary));", "")
    if optional:
        base = replace(base, "drop_in_place::<Payload>", "drop_in_place::<Option<Payload>>")
    hist = HISTORY.read_text(encoding="utf-8").split("mod l1_map;")[1].split("fn main()")[0]
    if natural:
        hist = replace(hist, "#[inline(never)]\n    pub fn record(", "#[inline(always)]\n    pub fn record(")
        hist = replace(hist, "self.0.iter().rev().nth(49)", f"self.0.iter().nth_back({keep - 1})")
        raw_call = linked_call = "record"
    else:
        hist = expanded_history(hist, raw, linked, keep)
        raw_call, linked_call = f"record::<{raw}>", f"record::<{linked}>"
    base = replace(base, "use up::*;", "use up::*;\nmod l1_map;\n" + hist)
    base = replace(base, "linked: [u64; 4],", "linked: engine::History<Linked>,")
    base = replace(base, "history: [u64; 4],", "history: engine::History<Raw>,")
    base = replace(base, "add_raw(&mut engine.history, height, &raw);",
                   f"engine.history.{raw_call}(height, Raw(raw.0));")
    base = replace(base, "add_link(&mut engine.linked, height, &linked);",
                   f"engine.linked.{linked_call}(height, Linked(linked.0));")
    model = MAP.read_text(encoding="utf-8")
    if inline:
        for signature in ("    pub fn insert(&mut self, key: K, value: V) -> Option<V> {", "    pub fn entry("):
            model = replace(model, signature, "    #[inline(always)]\n" + signature)
    if natural:
        model = replace(model, "#[inline(always)]\n    pub fn insert(&mut self, key:",
                        "#[inline]\n    pub fn insert(&mut self, key:")
    return base, model


def objects(out, inline_drops=(), inspect_thread=None, propagate=None, split=False, **variant):
    source, model = sources(**variant)
    if split:
        # Give the two previous variants distinct assignment sites, preserving
        # the replacement on unwind in both cases. This ends History::record.
        source = replace(source, "self.0 = self.0.split_off(&k);", """
            let tail = self.0.split_off(&k);
            if let L1Map::Small(_) = self.0 {
                self.0 = tail;
                return;
            }
            self.0 = tail;""")
    (out / "end_root.rs").write_text(source.replace("../../RE-009-", str(ITEMS) + "/RE-009-"), encoding="utf-8")
    (out / "l1_map.rs").write_text(model, encoding="utf-8")
    # Keep compiler-private constant names stable across independent scratch directories.
    flags = [*RUST, f"--remap-path-prefix={out}=selector", f"--remap-path-prefix={ROOT}=repo"]
    lib = out / "libup.rlib"
    subprocess.run([*flags, "--crate-type=rlib", "--crate-name=up", "-Ccodegen-units=16",
                    "-o", lib, SELECTOR / "up.rs"], cwd=ROOT, check=True)
    options = []
    if inspect_thread:
        options = [f"-Cllvm-args=-filter-print-funcs={inspect_thread}", "-Cllvm-args=-print-before=instcombine"]
    if propagate:
        options = [f"-Cllvm-args=-force-attribute={propagate}:nounwind", "-Cllvm-args=-split-spill-mode=size"]
    run = subprocess.run([*flags, *options, "--extern", f"up={lib}", "--crate-type=staticlib", "--crate-name=end_root",
                    "-Ccodegen-units=16", "-Cllvm-args=-import-instr-limit=60", "-Cllvm-args=-inline-threshold=200", "-Clto=thin",
                    *(f"-Cllvm-args=-force-attribute={name}:alwaysinline" for name in inline_drops),
                    "-Crelocation-model=pie", "-Csave-temps", "--out-dir", out, out / "end_root.rs"],
                   cwd=ROOT, check=True, stderr=subprocess.PIPE if inspect_thread else None)
    if inspect_thread:
        definitions = re.findall(r"^; Function Attrs: (.*)\ndefine void @" + re.escape(inspect_thread) + r"\(",
                                 run.stderr.decode(), re.M)
        if not definitions or not all("nounwind" in attrs.split() for attrs in definitions):
            raise ValueError("missing std thread nounwind evidence")
    return sorted(out.glob("end_root.end_root*.rcgu.o"))


def extract(paths, extra=()):
    functions = {}
    for path in paths:
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if obj["e_type"] != "ET_REL" or obj["e_machine"] != "EM_X86_64":
            raise ValueError("object format")
        symbols = obj.get_section_by_name(".symtab")
        for sym in symbols.iter_symbols():
            name = sym.name
            if not sym["st_size"] or not any(k in name for k in (*extra, "6l1iter", "8selector17h", "6engine4step17h", "option..Option$LT$end_root..Payload")):
                continue
            sec = obj.get_section(sym["st_shndx"])
            body = sec.data()
            if sym["st_value"] or len(body) != sym["st_size"] or name in functions or sym["st_info"]["type"] != "STT_FUNC":
                raise ValueError("function section")
            rela = obj.get_section_by_name(".rela" + sec.name)
            if rela is None or rela["sh_info"] != sym["st_shndx"]:
                raise ValueError("relocation section")
            fields = []
            for r in rela.iter_relocations():
                ref = symbols.get_symbol(r["r_info_sym"])
                label = ref.name or obj.get_section(ref["st_shndx"]).name
                # ThinLTO suffixes anonymous constants with an object identifier.
                # Preserve the content hash, local ordinal, all named symbols and every code byte.
                label = re.sub(r"^(anon\.[0-9a-f]{32}\.\d+)\.llvm\.\d+$", r"\1", label)
                fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], label.removeprefix(".text.")])
            functions[name] = (body, sorted(fields))
    return functions


def compile_case(**variant):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        return extract(objects(Path(tmp), **variant))


if __name__ == "__main__":
    for variant in ({}, {"optional": False}, {"inline": False}, {"keep": 49}, {"raw": 4, "linked": 5}):
        print(variant)
        for name, (body, fields) in compile_case(**variant).items():
            print(name, len(body), len(fields), hashlib.sha256(body).hexdigest())


def compile_with_sites(inline_drops=(), **options):
    import unwind_compare_115 as uc

    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        paths = objects(Path(tmp), inline_drops, **options)
        functions = extract(paths, ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",) if inline_drops else ())
        name, = [k for k in functions if "8selector17h" in k]
        frames = []
        for path in paths:
            obj = uc.Object(path.read_bytes())
            for names, section, offset, size in obj.functions():
                if name in names:
                    frame = obj.frame(section, offset)
                    if frame["range"] != size or obj.body(section, offset, size)[0] != functions[name][0]:
                        raise ValueError("selector frame")
                    frames.append(frame["sites"])
        sites, = frames
        return functions, sites
