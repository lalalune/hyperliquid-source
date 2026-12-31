"""Static #115 check of the validator -> signer filter_map closure (0x5a321c0). Only rustc is run."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "staking_batch1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest
FLAGS = ["--edition=2024", "--crate-type=staticlib", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16", "--emit=obj"]
START, END = 0x5A321C0, 0x5A32261
GOT, SIGNER_OF, ERROR_DROP = 0x64E4F48, 0x3C3F5A0, 0x5A4A6F0
CALLERS = (0x5BA2289, 0x5BA255C)
PLAN = [(0x2E, 9, "signer_of", b"\xff\x15"), (0x8B, 4, "drop_in_place", b"\xe8")]


def build(source, flags=FLAGS):
    hits = []
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        (folder / "signers.rs").write_text(source)
        subprocess.run(["rustc", "+1.95.0", *flags, "signers.rs"], cwd=folder, check=True,
                       capture_output=True)
        for obj in sorted(folder.glob("*.o")):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                symbols = elf.get_section_by_name(".symtab")
                for rela in elf.iter_sections():
                    if rela["sh_type"] != "SHT_RELA":
                        continue
                    text = elf.get_section(rela["sh_info"])
                    if "call_mut" not in text.name:
                        continue
                    fields = []
                    for r in rela.iter_relocations():
                        sym = symbols.get_symbol(r["r_info_sym"])
                        fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], sym.name))
                    if any(f[3] == "signer_of" for f in fields):
                        hits.append((text.data(), sorted(fields)))
    require(len(hits) == 1, "unique closure definition")
    return hits[0]


def compare(body, target, rels):
    require(len(body) == len(target) == END - START, "extent")
    require(len(rels) == len(PLAN), "relocation count")
    masks, bindings = [], []
    for (at, kind, addend, sym), (want_at, want_kind, frag, prefix) in zip(rels, PLAN):
        require((at, kind, addend) == (want_at, want_kind, -4) and frag in sym, "object binding")
        require(body[at:at + 4] == bytes(4), "unplaced object field")
        require(target[at - len(prefix):at] == prefix, "instruction")
        masks.append(dict(offset=at, kind=kind, width=4, addend=-4))
        bindings.append(dict(offset=at, symbol=sym,
                             destination=hex(START + at + 4 + struct.unpack_from("<i", target, at)[0])))
    require(bindings[0]["destination"] == hex(GOT) and bindings[1]["destination"] == hex(ERROR_DROP),
            "destinations")
    result = base.compare(body, target, masks)
    require(result["relocation_qualified"], "non-relocation difference")
    return dict(name="validator signer filter_map closure", start=START, end=END,
                source_body_sha256=digest(body), target_body_sha256=digest(target),
                bindings=bindings, relocations=masks, comparison=result)


def check_node(node):
    expected = {START: END - START, SIGNER_OF: 477}
    require(node.fdes(expected) == expected, "closure and signer_of FDEs")
    require(node.relative(GOT) == SIGNER_OF, "GOT slot holds signer_of")
    for at in CALLERS:
        call = node.read(at, 5)
        require(call[0] == 0xE8 and at + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    return {hex(k): digest(node.read(k, v)) for k, v in expected.items()}


def verify(rebuild, write=False):
    node = base.Node()
    witnesses = check_node(node)
    print(HERE.name, "Linux x86-64 #115", base.TARGET)
    source = (HERE / "signers.rs").read_text()
    binary, records = HERE / "body.bin", HERE / "records.json"
    if rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        print("rustc +1.95.0", *FLAGS, "signers.rs")
        body, rels = build(source)
        require((body, rels) == build(source), "repeat build")
    else:
        body = binary.read_bytes()
        rels = json.loads(records.read_text())["object_relocations"]
        rels = [tuple(r) for r in rels]
    target = node.read(START, END - START)
    row = compare(body, target, rels)
    report = dict(target_sha256=base.TARGET, source_sha256=digest(source.encode()), flags=FLAGS,
                  fde_sha256=witnesses, object_relocations=[list(r) for r in rels], record=row)
    print(json.dumps(row, sort_keys=True))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(base.rejected(lambda: compare(body, bytes(bad), rels)), f"mutation {i}")
    print("Rejected all", len(target), "single-byte target mutations, including both destinations")
    if rebuild:
        for old, new in [("key: Address", "key: &Address"),
                         ("    B(Box<Error>),\n    T(String, String, Vec<String>),\n    O(Option<Box<[u8]>>, String),\n    M(BTreeMap<u64, String>),\n", ""),
                         ("Last = 0x1a1", "Last = 0x1a0")]:
            require(source.count(old) == 1, old)
            changed = source.replace(old, new).replace("signer_of(state, *u)", "signer_of(state, u)") \
                if new == "key: &Address" else source.replace(old, new)
            try:
                cb, cr = build(changed)
                ok = base.rejected(lambda: compare(cb, target, cr))
                print("Rejected" if ok else "ACCEPTED", repr(old), "->", repr(new), len(cb), digest(cb))
            except (ValueError, AssertionError) as e:
                ok = True
                print("Rejected", repr(old), "->", repr(new), "(", e, ")")
            require(ok, old)
    if write:
        binary.write_bytes(body)
        records.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    require(binary.read_bytes() == body and json.loads(records.read_text()) == report, "saved evidence")
    print("OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild or args.write, args.write)
