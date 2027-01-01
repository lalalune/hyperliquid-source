"""RE-007 #3916: compile the fill liquidation record JSON serializer and compare it with node #115 0x514c7b0."""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x514C7B0, 0x514C8F7
SYMBOL = "<liquidation_info::LiquidationInfo as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>>>"
CALLER = (0x5081CAE, 0x5081BD0, 0x5081DAB)
COMPOUND = "<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::CompactFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, "
RESERVE = "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>"
"""Object offset, ELF relocation type, check, expected built symbol or literal, node #115 destination."""
SITES = [
    (71, 2, "str", "liquidatedUser", 0x91E401),
    (84, 4, "call", COMPOUND + "core::option::Option<liquidation_info::User>>", 0x5072C50),
    (106, 2, "str", "markPx", 0x91E40F),
    (122, 4, "call", COMPOUND + "liquidation_info::Px>", 0x507EFC0),
    (144, 2, "str", "method", 0x91E415),
    (160, 4, "call", COMPOUND + "liquidation_info::LiquidationMethod>", 0x50A1580),
    (240, 9, "got", "serde_json::error::Error::syntax", 0x64E0B08),
    (281, 4, "call", RESERVE, 0x5963A10),
    (317, 4, "call", RESERVE, 0x5963A10),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return [n.split(".llvm.")[0] for n in out.stdout.split("\n")[:len(names)]]


def strip_hash(name):
    """Legacy-mangled names end in ::h and 16 hex digits."""
    if len(name) > 19 and name[-19:-16] == "::h":
        return name[:-19]
    return name


def extract(elf, sym):
    """Body bytes and (offset, type, addend, name, literal) for each relocation."""
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    table = elf.get_section_by_name(".symtab")
    raw = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    t = table.get_symbol(r["r_info_sym"])
                    literal = None
                    if t["st_info"]["type"] == "STT_OBJECT":
                        held = elf.get_section(t["st_shndx"])
                        literal = held.data()[t["st_value"]:t["st_value"] + t["st_size"]]
                    raw.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], t.name, literal))
    raw.sort()
    names = demangle([r[3] for r in raw])
    return body, [(o, k, a, strip_hash(n), lit) for (o, k, a, _, lit), n in zip(raw, names)]


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0", RUSTFLAGS="")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--bin", "liquidation_info",
               "--", "-C", "save-temps", "-C", "symbol-mangling-version=v0"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found = []
        for obj in sorted(Path(tmp, "release/deps").glob("liquidation_info-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                if name == SYMBOL:
                    found.append(extract(elf, sym))
        check(len(found) == 1, "built symbol found %d times" % len(found))
        return found[0]


class Target:
    def __init__(self, data):
        self.elf = ELFFile(io.BytesIO(data))
        self.data = data
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        self.dyn = {p: (i, a) for p, i, a in
                    struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data())}

    def read(self, va, size):
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                off = seg["p_offset"] + va - seg["p_vaddr"]
                return self.data[off:off + size]
        raise ValueError("unmapped %#x" % va)

    def function(self):
        """Captured body plus a fact string for every relocation destination."""
        check(self.fdes.get(START) == END, "FDE extent")
        body = self.read(START, END - START)
        facts = {}
        for off, _, how, want, dst in SITES:
            got = START + off + 4 + struct.unpack_from("<i", body, off)[0]
            check(got == dst, "destination at +%d" % off)
            if how == "call":
                check(dst in self.fdes, "call target %#x is not an FDE start" % dst)
                facts[off] = "direct call to FDE %#x..%#x" % (dst, self.fdes[dst])
            elif how == "got":
                info, value = self.dyn[dst]
                check(info == 8 and value in self.fdes, "GOT slot %#x" % dst)
                facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, value)
            else:
                check(self.read(dst, len(want)) == want.encode(), "key bytes at %#x" % dst)
                facts[off] = "key %r at %#x" % (want, dst)
        caller = self.read(CALLER[0], 5)
        check(caller[0] == 0xE8 and CALLER[0] + 5 + struct.unpack_from("<i", caller, 1)[0] == START, "caller")
        check(self.fdes.get(CALLER[1]) == CALLER[2], "caller FDE")
        return body, facts


def compare(body, edges, captured):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, k) for o, k, *_ in edges] == [(o, k) for o, k, *_ in SITES], "relocation layout")
    mask = set()
    for (off, kind, addend, name, literal), (_, _, how, want, _) in zip(edges, SITES):
        check(addend == -4, "addend at +%d" % off)
        if how == "str":
            check(literal == want.encode(), "key literal at +%d" % off)
        else:
            check(name == want, "source symbol at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, edges, captured):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    masked = {o + k for o, *_ in SITES for k in range(4)}
    last = max(i for i in range(len(body)) if i not in masked)
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target end", body, edges, flip(captured, last)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("swapped entries", body, swap(1, edges[1][:3] + (edges[3][3],) + edges[1][4:]), captured),
             ("other key", body, swap(2, edges[2][:4] + (b"markPy",)), captured),
             ("other import", body, swap(6, edges[6][:3] + ("serde_json::error::Error::io",) + edges[6][4:]), captured)]
    for label, b, e, c in cases:
        try:
            compare(b, e, c)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise ValueError("control accepted: " + label)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    captured, facts = Target(data).function()
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured)
    controls(body, edges, captured)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(key="liquidation_info_serialize", component="risk", start=START, end=END, symbol=SYMBOL,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, caller=dict(call=CALLER[0], fde=[CALLER[1], CALLER[2]]),
                  relocations=[dict(offset=o, width=4, kind=k, addend=a) for o, k, a, *_ in edges],
                  bindings=[dict(offset=e[0], source=e[3] if s[2] != "str" else "literal %r" % s[3],
                                 target=facts[e[0]]) for e, s in zip(edges, SITES)])
    text = json.dumps(dict(target_sha256=SHA, functions=[record]), indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    n = record["non_relocation_equal"]
    print("liquidation_info_serialize: %d/%d raw equal, %d/%d outside relocation fields" % (
        record["raw_equal"], END - START, n, n))


if __name__ == "__main__":
    main()
