"""RE-010 #3924. Timed validator registration delegation, static node #115 comparison."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = HERE.parent / "RE-010-node115-dispatch-high-spot-send-drop/verify.py"
spec = importlib.util.spec_from_file_location("spot_verify", HELPER)
util = importlib.util.module_from_spec(spec)
spec.loader.exec_module(util)
check, read, edge, sha = util.check, util.read, util.edge, util.sha
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x55FBB50, 0x55FBC6D
DROP, SLOT, SUBMIT = 0x5630000, 0x64E7E70, 0x3C34FD0
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=16"]
LIB = FLAGS + ["--crate-type=rlib", "ext.rs"]
BIN = FLAGS + ["-Clto=thin", "--extern", "ext=libext.rlib", "-Clink-arg=-Wl,--emit-relocs",
               "-Clink-arg=-Wl,--no-relax", "main.rs", "-o", "trial"]


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def target():
    check(sha(NODE.read_bytes()) == SHA, "node 115 hash")
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    for begin, end in [(START, END), (DROP, 0x563034A), (0x560FA10, 0x560FF75),
                       (0x55F3D50, 0x55F4020)]:
        check(f" pc={begin:016x}..{end:016x}" in frames, "FDE " + hex(begin))
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        call = 0x560FEC7
        check(read(elf, call - 6, 6) == bytes.fromhex("4c89f24c89f1"), "same user twice")
        check(edge(read(elf, call, 5), call, 1, b"\xe8") == START, "timed validator call")
        # Timed token_delegate uses the same two operations.
        check(edge(read(elf, 0x55F3D8A, 5), 0x55F3D8A, 1, b"\xe8") == DROP, "error drop")
        check(edge(read(elf, 0x55F3E7C, 6), 0x55F3E7C, 2, b"\xff\x15") == SLOT, "submit slot")
        util.check_got(elf, SLOT, SUBMIT)
        return read(elf, START, END - START)


def build(source, negative=False):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as folder:
        path = Path(folder)
        shutil.copyfile(HERE / "ext.rs", path / "ext.rs")
        (path / "main.rs").write_text(source)
        subprocess.run(LIB, cwd=path, check=True)
        subprocess.run(BIN, cwd=path, check=True)
        binary = path / "trial"
        with binary.open("rb") as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name(".symtab")
            funcs = [s for s in tab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
            func, = [s for s in funcs if s.name.startswith("_ZN4main8delegate17h")]
            va, size = func["st_value"], func["st_size"]
            body = read(elf, va, size)
            if negative:
                return body.hex()
            check(size == END - START, "delegate extent")
            drop, = [s for s in funcs if "main..LocalError$u20$as$u20$core..ops..drop..Drop$GT$4drop" in s.name]
            submit, = [s for s in funcs if s.name.startswith("_ZN3ext6submit17h")]
            slot = edge(body, va, 167, b"\xff\x15")
            util.check_got(elf, slot, submit["st_value"])
            fields = []
            for r in elf.get_section_by_name(".rela.text").iter_relocations():
                if va <= r["r_offset"] < va + size:
                    sym = tab.get_symbol(r["r_info_sym"])
                    fields.append(dict(offset=r["r_offset"]-va, width=4, kind=r["r_info_type"],
                                       symbol=sym.name, symbol_value=sym["st_value"], addend=r["r_addend"]))
            return dict(body=body.hex(), va=va, symbol=func.name, elf_sha256=sha(binary.read_bytes()),
                        fields=fields, drop=drop["st_value"], drop_symbol=drop.name, slot=slot,
                        submit=submit["st_value"], submit_symbol=submit.name)


def compare(link, node):
    body = bytes.fromhex(link["body"])
    check(len(node) == len(body) == 285, "extent")
    check([(r["offset"], r["kind"], r["width"]) for r in link["fields"]] ==
          [(59, 4, 4), (167, 9, 4)], "PLT32 and GOTPCREL")
    drop, got = link["fields"]
    check(edge(body, link["va"], 59, b"\xe8") == link["drop"] ==
          drop["symbol_value"] + drop["addend"] + 4, "linked error drop")
    check(edge(body, link["va"], 167, b"\xff\x15") == link["slot"] and
          (got["symbol"], got["symbol_value"], got["addend"]) ==
          (link["submit_symbol"], link["submit"], -4), "linked submit")
    check(edge(node, START, 59, b"\xe8") == DROP, "node error drop")
    check(edge(node, START, 167, b"\xff\x15") == SLOT, "node submission")
    diffs = [i for i, (x, y) in enumerate(zip(body, node)) if x != y]
    check(set(diffs) <= set(range(59, 63)) | set(range(167, 171)), "unmasked difference")
    return diffs


def controls(link, node):
    for i in range(len(node)):
        changed = bytearray(node)
        changed[i] ^= 1
        try:
            compare(link, changed)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation at {i}")
    return len(node)


def measure():
    version = subprocess.check_output(FLAGS[:2] + ["-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    node = target()
    src = (HERE / "main.rs").read_text()
    link = build(src)
    check(link == build(src), "non-deterministic links")
    diffs = compare(link, node)
    control = src.split("fn main()")[0] + "fn main() { std::hint::black_box(delegate as *const ()); }"
    longer = build(control, negative=True)
    check(len(bytes.fromhex(longer)) == 288, "address-taken extent")
    return dict(component="action-dispatch", issue=3924, node_sha256=SHA, compiler=version,
                commands=[LIB, BIN], source_sha256={p.name: sha(p.read_bytes()) for p in HERE.glob("*.rs")},
                helper_sha256=sha(HELPER.read_bytes()), identical_builds=2, start=START, end=END,
                target_sha256=sha(node), linked=link, source_body_sha256=sha(bytes.fromhex(link["body"])),
                differing_offsets=diffs, raw_equal=285-len(diffs), non_relocation_equal=277,
                relocations=[dict(link["fields"][0], destination=hex(DROP)),
                             dict(link["fields"][1], destination=hex(SLOT), pointee=hex(SUBMIT))],
                rejected_target_mutations=controls(link, node), address_taken_body=longer)


if __name__ == "__main__":
    print(HERE.name, SHA)
    record = measure()
    check(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004) == record, "record drift")
    check((HERE / "rebuilt.hex").read_text().strip() == record["linked"]["body"], "body drift")
    print("two identical links", record["linked"]["elf_sha256"])
    print(hex(START), hex(END), "raw equal", record["raw_equal"], "of 285, non-relocation 277 of 277")
    print("PLT32 +59", hex(DROP), "GOTPCREL +167", hex(SLOT), "RELATIVE", hex(SUBMIT))
    print("target mutations rejected", record["rejected_target_mutations"], "address-taken control 288 B")
