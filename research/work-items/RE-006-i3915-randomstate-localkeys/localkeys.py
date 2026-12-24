"""The promoted LocalKey constants of std RandomState::new::KEYS in node 115, compared with the object rustc emits.

Static analysis only: the captured binary is read as data and never run.

  localkeys.py --scan         find the KEYS accessor bodies, the .data.rel.ro words that point at them and their lea referrers (target.json)
  localkeys.py --build DIR    build the probe crate (HashMap::new, codegen-units 16, LLVM inlining suppressed so LocalKey::with stays a call)
  localkeys.py --objects DIR  read the probe LocalKey section, write probe.bin and records.json
  localkeys.py --verify       recheck records.json and probe.bin against node 115

std declares KEYS with thread_local!, which expands to a const LocalKey { inner: __getit }. A caller that keeps
LocalKey::with out of line passes a reference to that const, so rustc promotes it into an 8-byte .data.rel.ro object
holding one pointer to <__getit as FnOnce>::call_once. In node 115 the pointer is one R_X86_64_RELATIVE word.
"""
import argparse, hashlib, io, json, os, re, struct, subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-006-i3915-randomstate-localkeys"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NL = chr(10)
HEAD = bytes.fromhex("48c7c1b0fbffff64488b0425000000004801c864807910007401c3534889fe"
                     "64488b3c2500000000488dbfb0fbffff4889c3e8")
TAIL = bytes.fromhex("4889d85bc3")
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
SOURCE = "pub fn mk() -> std::collections::HashMap<u64, u64> { std::collections::HashMap::new() }" + NL
FLAGS = "-C save-temps -C llvm-args=-inline-threshold=-1000"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if digest(self.data) != SHA:
            raise ValueError("target digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.sections = list(self.elf.iter_sections())
        self.relative = {r["r_offset"]: r["r_addend"] for r in self.elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}
        text = self.elf.get_section_by_name(".text")
        self.text_base = text["sh_addr"]
        self.text = self.data[text["sh_offset"]:text["sh_offset"] + text["sh_size"]]

    def read(self, va, size):
        for s in self.sections:
            a = s["sh_addr"]
            if a and a <= va < a + s["sh_size"] and s["sh_type"] != "SHT_NOBITS":
                o = s["sh_offset"] + va - a
                return self.data[o:o + size]
        raise ValueError("unmapped " + hex(va))

    def accessors(self):
        """Start of every KEYS accessor body: TLS block at fs:-0x450, state byte +0x10, slow path call."""
        found = {}
        for m in re.finditer(re.escape(HEAD), self.text):
            p = m.end()
            if self.text[p + 4:p + 9] == TAIL:
                found[self.text_base + m.start()] = self.text_base + p + 4 + struct.unpack_from("<i", self.text, p)[0]
        return found

    def leas(self, targets):
        out = {t: [] for t in targets}
        for m in LEA.finditer(self.text):
            p = m.start() + 3
            t = self.text_base + p + 4 + struct.unpack_from("<i", self.text, p)[0]
            if t in out:
                out[t].append(self.text_base + m.start())
        return out


def scan():
    node = Node()
    acc = node.accessors()
    lo = node.elf.get_section_by_name(".data.rel.ro")
    lo, hi = lo["sh_addr"], lo["sh_addr"] + lo["sh_size"]
    words = sorted(o for o, a in node.relative.items() if a in acc and lo <= o < hi)
    leas = node.leas(words)
    rows = []
    for w in words:
        if not leas[w]:
            raise ValueError("no lea referrer for " + hex(w))
        rows.append(dict(address=hex(w), accessor=hex(node.relative[w]), slow_path=hex(acc[node.relative[w]]),
                         lea_referrers=[hex(r) for r in leas[w]], target_body_sha256=digest(node.read(w, 8))))
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, accessors={hex(a): hex(s) for a, s in sorted(acc.items())},
                                                      records=rows), indent=1) + NL)
    print(len(acc), "KEYS accessor bodies (fs:-0x450, state byte +0x10)")
    for a, s in sorted(acc.items()):
        print(" accessor", hex(a), "slow path", hex(s))
    for r in rows:
        print(r["address"], "-> accessor", r["accessor"], "lea referrers", len(r["lea_referrers"]), "first", r["lea_referrers"][0])
    print(len(rows), ".data.rel.ro words point at a KEYS accessor")


def build(directory):
    (directory / "src").mkdir(parents=True, exist_ok=False)
    (directory / "Cargo.toml").write_text(NL.join(["[package]", "name = \"lk\"", "version = \"0.1.0\"", "edition = \"2021\"",
                                                   "[lib]", "crate-type = [\"rlib\"]", "[profile.release]", "codegen-units = 16", ""]))
    (directory / "src/lib.rs").write_text(SOURCE)
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS=FLAGS)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"], cwd=directory, env=env, check=True)
    print("built with", subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(), "RUSTFLAGS", FLAGS)


def probe_object(directory):
    """The 8-byte .data.rel.ro section whose one R_X86_64_64 names a FnOnce::call_once that calls __tls_get_addr and get_or_init_slow."""
    elves, calls, hits = [], {}, []
    for path in sorted(directory.glob("target/release/deps/lk-*.rcgu.o")):
        data = path.read_bytes()
        if data[:4] == b"\x7fELF":
            elves.append(ELFFile(io.BytesIO(data)))
    for elf in elves:
        symtab = elf.get_section_by_name(".symtab")
        for rela in elf.iter_sections():
            if rela["sh_type"] == "SHT_RELA" and elf.get_section(rela["sh_info"]).name.startswith(".text."):
                calls.setdefault(elf.get_section(rela["sh_info"]).name[len(".text."):], set()).update(
                    symtab.get_symbol(r["r_info_sym"]).name for r in rela.iter_relocations())
    for elf in elves:
        symtab = elf.get_section_by_name(".symtab")
        for rela in elf.iter_sections():
            if rela["sh_type"] != "SHT_RELA":
                continue
            target = elf.get_section(rela["sh_info"])
            if not target.name.startswith(".data.rel.ro") or target["sh_size"] != 8:
                continue
            relocs = list(rela.iter_relocations())
            if len(relocs) != 1 or relocs[0]["r_offset"] != 0 or relocs[0]["r_info_type"] != 1 or relocs[0]["r_addend"] != 0:
                continue
            sym = symtab.get_symbol(relocs[0]["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name[len(".text."):]
            called = calls.get(name, set())
            if "FnOnce9call_once" in name and "__tls_get_addr" in called and any("get_or_init_slow" in c for c in called):
                hits.append((target.data(), name, sorted(called)))
    if len(hits) != 1:
        raise ValueError("expected one LocalKey object, found %d" % len(hits))
    return hits[0]


def objects(directory):
    body, section, called = probe_object(directory)
    target = json.loads((HERE / "target.json").read_text())["records"]
    (HERE / "probe.bin").write_bytes(body)
    rows = [dict(r, source_offset=0, source_body_sha256=digest(body),
                 relocations=[dict(offset=0, width=8, kind=8, addend=int(r["accessor"], 16))]) for r in target]
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(body), probe_pointer_section=section,
                                                       probe_pointer_callees=called, records=rows), indent=1) + NL)
    print("probe LocalKey object: 8 B, R_X86_64_64 to", section)
    print(" that function relocates against", " ".join(called))
    print("for", len(rows), "node 115 words")


def verify():
    node = Node()
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "probe.bin").read_bytes()
    if digest(blob) != doc["probe_sha256"] or len(blob) != 8:
        raise ValueError("probe.bin")
    acc = node.accessors()
    equal = 0
    for r in doc["records"]:
        va, accessor = int(r["address"], 16), int(r["accessor"], 16)
        target = node.read(va, 8)
        if node.relative.get(va) != accessor or accessor not in acc or digest(target) != r["target_body_sha256"]:
            raise ValueError("word " + r["address"])
        for lea in r["lea_referrers"]:
            p = int(lea, 16) - node.text_base
            if not LEA.match(node.text, p) or node.text_base + p + 7 + struct.unpack_from("<i", node.text, p + 3)[0] != va:
                raise ValueError("lea " + lea)
        equal += blob == target
        print(r["address"], 8, "B raw_equal", blob == target, "accessor", r["accessor"], "lea referrers", len(r["lea_referrers"]))
    print(equal, "of", len(doc["records"]), "words raw-equal,", 8 * len(doc["records"]), "B")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scan", action="store_true")
    mode.add_argument("--build", type=Path)
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.scan:
        return scan()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        return objects(args.objects.resolve())
    verify()


if __name__ == "__main__":
    main()
