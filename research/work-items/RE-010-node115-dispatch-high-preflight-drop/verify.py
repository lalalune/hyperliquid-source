"""RE-010 #3924. Check the preflight drop selector without linking target operands."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5626580, 0x562659B
SUCCESS, ERROR = 0x56374E0, 0x5630000
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=16", "-Clto=thin", "-Clink-arg=-Wl,--emit-relocs",
         "--crate-name", "release", "release.rs", "-o", "release"]


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def edge(body, base, field, opcode):
    require(body[field-len(opcode):field] == opcode, "branch kind")
    return base + field + 4 + struct.unpack_from("<i", body, field)[0]


def target():
    require(sha(NODE.read_bytes()) == SHA, "node 115 hash")
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    for begin, end in [(START, END), (SUCCESS, 0x56376E1), (ERROR, 0x563034A),
                       (0x5620AA0, 0x5620AB3), (0x55F4760, 0x55F4D56), (0x55F4D60, 0x55F52D0)]:
        require(f" pc={begin:016x}..{end:016x}" in frames, "FDE " + hex(begin))
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        for call, tags in [(0x55F4D43, 0x55F4A94), (0x55F52BD, 0x55F508E)]:
            site = read(elf, call - 8, 13)
            require(site[:8] == bytes.fromhex("488dbc24b0000000"), "preflight stack slot")
            require(edge(site, call - 8, 9, b"\xe8") == START, "landing pad call")
            checks = read(elf, tags, 12)
            require(checks[:4] == bytes.fromhex("3c100f84") and
                    checks[8:] == bytes.fromhex("3c0f0f85"), "caller tags")
        # Independent plain Result release selector distinguishes the two tails.
        plain = read(elf, 0x5620AA0, 19)
        require(plain[:9] == bytes.fromhex("803f0f75094883c710"), "plain reply")
        require(edge(plain, 0x5620AA0, 10, b"\xe9") == ERROR, "plain error")
        require(edge(plain, 0x5620AA0, 15, b"\xe9") == SUCCESS, "plain success")
        return read(elf, START, END - START)


def build(source):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as folder:
        path = Path(folder)
        (path / "release.rs").write_text(source)
        subprocess.run(FLAGS, cwd=path, check=True)
        binary = path / "release"
        with binary.open("rb") as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name(".symtab")
            funcs = [s for s in tab.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
            glue, = [s for s in funcs if "drop_in_place" in s.name and "release..Success" in s.name]
            start, size = glue["st_value"], glue["st_size"]
            fields = []
            for rel in elf.get_section_by_name(".rela.text").iter_relocations():
                if start <= rel["r_offset"] < start + size:
                    fields.append(dict(offset=rel["r_offset"] - start, kind=rel["r_info_type"],
                                       addend=rel["r_addend"], width=4,
                                       symbol_value=tab.get_symbol(rel["r_info_sym"])["st_value"]))
            for field, name in zip(fields, ["Success", "ActionError"], strict=True):
                method, = [s for s in funcs if f"release..{name}$u20$as$u20$core..ops..drop..Drop$GT$4drop" in s.name]
                field.update(rebuilt_symbol=method.name, rebuilt_destination=method["st_value"])
            return dict(va=start, symbol=glue.name, elf_sha256=sha(binary.read_bytes()),
                        body=read(elf, start, size).hex(), fields=fields)


def compare(link, node):
    body = bytes.fromhex(link["body"])
    require(len(body) == len(node) == END - START, "extent")
    mask = set()
    for r, (off, op, dest) in zip(link["fields"], [(13, b"\x0f\x85", SUCCESS),
                                                   (22, b"\xe9", ERROR)], strict=True):
        require((r["kind"], r["offset"], r["width"]) == (4, off, 4), "PLT32 field")
        actual = edge(body, link["va"], off, op)
        require(actual == r["symbol_value"] + r["addend"] + 4 == r["rebuilt_destination"],
                "linked Drop method")
        require(edge(node, START, off, op) == dest, "node drop edge")
        mask.update(range(off, off + 4))
    diffs = [i for i, (x, y) in enumerate(zip(body, node)) if x != y]
    require(set(diffs) <= mask, "unmasked difference")
    return diffs


def controls(link, node):
    for i in range(len(node)):
        mutant = bytearray(node)
        mutant[i] ^= 1
        try:
            compare(link, mutant)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation at {i}")
    swapped = bytearray(node)
    for off, dest in [(13, ERROR), (22, SUCCESS)]:
        struct.pack_into("<i", swapped, off, dest - (START + off + 4))
    try:
        compare(link, swapped)
    except ValueError as exc:
        require(str(exc) == "node drop edge", "wrong reason")
        return dict(rejected_target_mutations=len(node), rejected_swapped_tails=True)
    raise ValueError("accepted swapped node release targets")


def measure():
    version = subprocess.check_output(FLAGS[:2] + ["-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    node = target()
    src = (HERE / "release.rs").read_text()
    link = build(src)
    require(link == build(src), "non-deterministic links")
    diffs = compare(link, node)
    inverse = build(src.replace("Result<Option<Success>, ActionError>", "Option<Result<Success, ActionError>>"))
    require(len(bytes.fromhex(inverse["body"])) == 28, "inverse nesting control")
    return dict(component="action-dispatch", issue=3924, node_sha256=SHA, compiler=version,
                command=FLAGS, source_sha256=sha(src.encode()), identical_builds=2,
                start=START, end=END, target_sha256=sha(node), linked=link,
                source_body_sha256=sha(bytes.fromhex(link["body"])), differing_offsets=diffs,
                raw_equal=len(node) - len(diffs), non_relocation_equal=len(node) - 8,
                relocations=[dict(r, destination=hex(dest)) for r, dest in
                             zip(link["fields"], [SUCCESS, ERROR], strict=True)],
                controls=controls(link, node), inverse_nesting_body=inverse["body"])


if __name__ == "__main__":
    print(HERE.name, SHA)
    record = measure()
    require(record == json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004), "record drift")
    require(record["linked"]["body"] == (HERE / "rebuilt.hex").read_text().strip(), "body drift")
    print("two identical links", record["linked"]["elf_sha256"])
    print(hex(START), hex(END), "raw equal", record["raw_equal"], "of 27, non-relocation 19 of 19")
    for row in record["relocations"]:
        print("PLT32", row["offset"], row["rebuilt_symbol"], "->", row["destination"])
    print(record["controls"], "inverse nesting rejected at 28 bytes")
