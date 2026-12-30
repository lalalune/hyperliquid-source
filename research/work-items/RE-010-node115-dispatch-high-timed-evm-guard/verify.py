"""Static comparison of the timed SendToEvmWithData guard, issue #3924."""
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x58C17E0, 0x58C1861
SEND = 0x5577ED0
FIELD = 30
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
         "-Clink-arg=-Wl,--emit-relocs", "--crate-name", "timed", "main.rs", "-o", "probe"]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    check(len(data) == size, "short ELF read")
    return data


def displacement(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def direct(data, va, field):
    check(data[field - 1] == 0xe8, "expected CALL rel32")
    return va + field + 4 + displacement(data, field)


def target():
    check(sha(NODE.read_bytes()) == SHA, "wrong target")
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    for begin, end in [(START, END), (SEND, 0x55788D8), (0x54FB060, 0x54FB8C9),
                       (0x55F99B0, 0x55FAA79)]:
        check(f" pc={begin:016x}..{end:016x}" in frames, "FDE " + hex(begin))
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        call = 0x54FB6A3
        check(direct(read(elf, call, 5), call, 1) == START, "timed wrapper")
        lea = read(elf, 0x55F9A1B, 7)
        check(lea[:3] == bytes.fromhex("488d05"), "router table lea")
        table = 0x55F9A22 + displacement(lea, 3)
        arm = table + displacement(read(elf, table + 75 * 4, 4), 0)
        check((table, arm) == (0x927B08, 0x55F9CA6), "router arm 75")
        code = read(elf, arm, 41)
        check(code[:10] == bytes.fromhex("4180bfad420000000f84"), "timed enable test")
        reject = arm + 14 + displacement(code, 10)
        check(read(elf, reject, 10) == bytes.fromhex("66c78424800000009200"), "disabled")
        check(direct(code, arm, 31) == SEND, "independent timed send")
        check(code[35:] == bytes.fromhex("66813c24a201"), "unit result")
        return read(elf, START, END - START)


def build(source):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as folder:
        path = Path(folder)
        (path / "main.rs").write_bytes(source)
        subprocess.run(FLAGS, cwd=path, check=True)
        binary = path / "probe"
        with binary.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            funcs = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
            guard, = [s for s in funcs if s.name.startswith("_ZN5timed5guard17h")]
            send, = [s for s in funcs if "timed..Fixture$u20$as$u20$timed..SendToEvm$GT$4send17h" in s.name]
            va, size = guard["st_value"], guard["st_size"]
            check(size == END - START, "guard extent")
            rel, = [r for r in elf.get_section_by_name(".rela.text").iter_relocations()
                    if va <= r["r_offset"] < va + size]
            base = symbols.get_symbol(rel["r_info_sym"])["st_value"]
            return dict(body=read(elf, va, size).hex(), va=va, send=send["st_value"],
                        symbol=send.name, elf_sha256=sha(binary.read_bytes()),
                        offset=rel["r_offset"] - va, kind=rel["r_info_type"],
                        symbol_value=base, addend=rel["r_addend"])


def compare(link, node):
    body = bytes.fromhex(link["body"])
    check(len(body) == len(node) == END - START, "extent")
    check((link["kind"], link["offset"]) == (4, FIELD), "R_X86_64_PLT32 at +30")
    dest = direct(body, link["va"], FIELD)
    check(dest == link["send"] == link["symbol_value"] + link["addend"] + 4, "link binding")
    check(direct(node, START, FIELD) == SEND, "node binding")
    diffs = [i for i, (a, b) in enumerate(zip(body, node)) if a != b]
    check(all(FIELD <= i < FIELD + 4 for i in diffs), "non-relocation difference")
    return diffs


def controls(link, node):
    rejected = []
    for i in range(len(node)):
        changed = bytearray(node)
        changed[i] ^= 1
        try:
            compare(link, changed)
        except ValueError:
            rejected.append(i)
    check(len(rejected) == len(node), "accepted target mutation")
    wrong = bytearray(node)
    struct.pack_into("<i", wrong, FIELD, 0x55774C0 - (START + FIELD + 4))
    changed = bytearray.fromhex(link["body"])
    changed[FIELD] ^= 1
    cases = {"recording handler": (link, wrong),
             "wrong relocation type": (dict(link, kind=2), node),
             "shifted relocation": (dict(link, offset=FIELD + 1), node),
             "wrong ELF addend": (dict(link, addend=link["addend"] + 1), node),
             "wrong linked call": (dict(link, body=changed.hex()), node)}
    for label, inputs in cases.items():
        try:
            compare(*inputs)
        except ValueError:
            continue
        raise ValueError("accepted " + label)
    return dict(rejected_target_bit_flips=len(rejected), rejected=list(cases))


def measure():
    version = subprocess.check_output(FLAGS[:2] + ["-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    node = target()
    source = (HERE / "main.rs").read_bytes()
    link = build(source)
    check(link == build(source), "two-build difference")
    diffs = compare(link, node)
    return dict(component="action-dispatch", issue=3924, node_sha256=SHA,
                compiler=version, command=FLAGS, source_sha256=sha(source), identical_builds=2,
                start=START, end=END, target_sha256=sha(node), linked=link,
                source_body_sha256=sha(bytes.fromhex(link["body"])), differing_offsets=diffs,
                raw_equal=len(node) - len(diffs), non_relocation_equal=len(node) - 4,
                relocations=[dict(offset=FIELD, width=4, kind=4, addend=link["addend"],
                                  destination=hex(SEND), rebuilt_symbol=link["symbol"])],
                controls=controls(link, node))


if __name__ == "__main__":
    print(HERE.name, SHA, flush=True)
    result = measure()
    check(result == json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304), "record drift")
    check(bytes.fromhex((HERE / "rebuilt.hex").read_text()).hex() == result["linked"]["body"],
          "source drift")
    print("two identical links", result["linked"]["elf_sha256"])
    print("FDE", hex(START), hex(END), "raw equal", result["raw_equal"], "of", END - START,
          "non-relocation equal", result["non_relocation_equal"], "of", END - START - 4)
    print("PLT32 +30", result["linked"]["symbol"], "->", hex(SEND))
    print(result["controls"])
