"""RE-010 #3924. Check the shared timed/recording SystemSpotSend unwind selector."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5946430, 0x5946451
ERROR, SLOT, FREE = 0x5951270, 0x64DF4A0, 0x635DE30
COMMAND = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--",
           "-Clink-arg=-Wl,--emit-relocs", "-Clink-arg=-Wl,--no-relax"]
INPUTS = ("Cargo.toml", "Cargo.lock", "release.rs")


def _strict_object_pairs_216_2234(pairs):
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
    return elf.stream.read(size)


def edge(data, base, field, op):
    check(data[field-len(op):field] == op, "opcode")
    return base + field + 4 + struct.unpack_from("<i", data, field)[0]


def check_got(elf, slot, dest):
    got = elf.get_section_by_name(".got")
    check(got["sh_addr"] <= slot <= got["sh_addr"] + got["sh_size"] - 8, "GOT bounds")
    rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == slot]
    check((rel["r_info_type"], rel["r_info_sym"], rel["r_addend"]) == (8, 0, dest),
          "R_X86_64_RELATIVE destination")


def target():
    check(sha(NODE.read_bytes()) == SHA, "node 115 hash")
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    for begin, end in [(START, END), (ERROR, 0x595159F), (FREE, 0x635DED5),
                       (0x5868EC0, 0x5869123), (0x5869130, 0x5869393)]:
        check(f" pc={begin:016x}..{end:016x}" in frames, "FDE " + hex(begin))
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        check_got(elf, SLOT, FREE)
        # Native jemalloc comparison node115-native-w3-tls-0320.
        check(sha(read(elf, FREE, 165)) ==
              "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61", "sdallocx")
        for caller in [0x5868EC0, 0x5869130]:
            data = read(elf, caller, 611)
            check(data[0x16a:0x175] == bytes.fromhex("0fb76c241081fda2010000"), "result word")
            check(edge(data, caller, 0x18a, b"\xff\x15") == SLOT, "success release")
            check(data[0x24b:0x250] == bytes.fromhex("488d7c2410"), "cleanup slot")
            check(edge(data, caller, 0x251, b"\xe8") == START, "unwind call")
        for site in [0x5863FB1, 0x5867210]:
            check(edge(read(elf, site, 5), site, 1, b"\xe8") == ERROR, "error release")
        return read(elf, START, END - START)


def inspect(binary):
    with binary.open("rb") as stream:
        elf = ELFFile(stream)
        tab = elf.get_section_by_name(".symtab")
        funcs = [s for s in tab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
        glue, = [s for s in funcs if "drop_in_place" in s.name and "spot_release..ActionError" in s.name]
        error, = [s for s in funcs if "spot_release..ActionError$u20$as$u20$core..ops..drop..Drop$GT$4drop" in s.name]
        free, = [s for s in funcs if s.name == "_rjem_sdallocx"]
        va, size = glue["st_value"], glue["st_size"]
        check(size == END - START, "complete symbol")
        body = read(elf, va, size)
        slot = edge(body, va, 28, b"\xff\x25")
        check_got(elf, slot, free["st_value"])
        fields = []
        for r in elf.get_section_by_name(".rela.text").iter_relocations():
            if va <= r["r_offset"] < va + size:
                sym = tab.get_symbol(r["r_info_sym"])
                fields.append(dict(offset=r["r_offset"] - va, kind=r["r_info_type"], width=4,
                                   symbol=sym.name, symbol_value=sym["st_value"], addend=r["r_addend"]))
        return dict(elf_sha256=sha(binary.read_bytes()), body=body.hex(), va=va, symbol=glue.name, fields=fields,
                    error=error["st_value"], error_symbol=error.name, got=slot, free=free["st_value"])


def build():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        path = Path(tmp)
        model = path / "model"
        model.mkdir()
        for name in INPUTS:
            shutil.copyfile(HERE / name, model / name)
        env = dict(os.environ, CARGO_HOME=str(path / "home"), CARGO_TARGET_DIR=str(path / "target"),
                   CARGO_BUILD_JOBS="6")
        subprocess.run(COMMAND, cwd=model, env=env, check=True)
        return inspect(path / "target/release/spot_release")


def compare(link, node):
    body = bytes.fromhex(link["body"])
    check(len(node) == len(body) == 33, "extent")
    check([(r["offset"], r["kind"], r["width"]) for r in link["fields"]] ==
          [(7, 4, 4), (28, 9, 4)], "PLT32 and GOTPCREL")
    branch, got = link["fields"]
    check(edge(body, link["va"], 7, b"\x0f\x85") == link["error"] ==
          branch["symbol_value"] + branch["addend"] + 4, "linked error tail")
    check(edge(body, link["va"], 28, b"\xff\x25") == link["got"] and
          (got["symbol"], got["symbol_value"], got["addend"]) ==
          ("_rjem_sdallocx", link["free"], -4), "linked free tail")
    check(edge(node, START, 7, b"\x0f\x85") == ERROR, "wrong error copy")
    check(edge(node, START, 28, b"\xff\x25") == SLOT, "wrong free slot")
    diffs = [i for i, (x, y) in enumerate(zip(body, node)) if x != y]
    check(set(diffs) <= set(range(7, 11)) | set(range(28, 32)), "outside fields")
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
    for off, wrong in [(7, 0x5630000), (28, SLOT + 8)]:
        changed = bytearray(node)
        struct.pack_into("<i", changed, off, wrong - (START + off + 4))
        try:
            compare(link, changed)
        except ValueError:
            continue
        raise ValueError("accepted wrong destination")
    return dict(rejected_target_mutations=33, rejected_error_copy="0x5630000", rejected_slot=hex(SLOT+8))


def measure():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    node = target()
    link = build()
    check(link == build(), "two-build symbol or relocation drift")
    diffs = compare(link, node)
    return dict(component="action-dispatch", issue=3924, node_sha256=SHA, compiler=version,
                command=COMMAND, inputs={n: sha((HERE/n).read_bytes()) for n in INPUTS},
                identical_windows=2, start=START, end=END, target_sha256=sha(node), linked=link,
                source_body_sha256=sha(bytes.fromhex(link["body"])), differing_offsets=diffs,
                raw_equal=33-len(diffs), non_relocation_equal=25,
                relocations=[dict(link["fields"][0], destination=hex(ERROR)),
                             dict(link["fields"][1], destination=hex(SLOT), pointee=hex(FREE))],
                controls=controls(link, node))


if __name__ == "__main__":
    print(HERE.name, SHA)
    record = measure()
    check(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234) == record, "record drift")
    check((HERE / "rebuilt.hex").read_text().strip() == record["linked"]["body"], "body drift")
    print("two identical windows", record["source_body_sha256"])
    print(hex(START), hex(END), "raw equal", record["raw_equal"], "of 33, non-relocation 25 of 25")
    print("PLT32 +7", hex(ERROR), "GOTPCREL +28", hex(SLOT), "RELATIVE", hex(FREE))
    print(record["controls"])
