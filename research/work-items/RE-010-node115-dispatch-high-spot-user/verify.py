"""RE-010 #3924. Both SpotUser handlers, with two GLOB_DAT checks per link."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = HERE.parent / "RE-010-node115-dispatch-high-system-spot-send/verify.py"
spec = importlib.util.spec_from_file_location("spot_send", HELPER)
util = importlib.util.module_from_spec(spec)
spec.loader.exec_module(util)
check, dest, sha = util.check, util.dest, util.sha
NODE = util.NODE
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 657
# FDE start, router call, wrapper call
COPIES = {"timed": (0x59DA050, 0x55FA61A, 0x5540210),
          "recording": (0x59D9DB0, 0x55FB6EA, 0x55028D0)}
GOT = 0x64DFB50
FIELDS = [(0x6f, 9, "488b1d", "memcmp", GOT),
          (0x10a, 4, "e8", "4send6lookup", 0x57F8FF0),
          (0x1a2, 9, "488b1d", "memcmp", GOT),
          (0x237, 4, "e8", "4send6remove", 0x51D7600),
          (0x267, 4, "e8", "4send3add", 0x51D3200)]
RUST = util.RUST + ["-Clto=thin", "-Clink-arg=-Wl,--emit-relocs",
                    "-Clink-arg=-Wl,--no-relax", "send.rs", "-o", "trial"]


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def memcmp(img, slot):
    got = img.elf.get_section_by_name(".got")
    check(got["sh_addr"] <= slot <= got["sh_addr"] + got["sh_size"] - 8, "GOT bounds")
    r, = [r for r in img.elf.get_section_by_name(".rela.dyn").iter_relocations()
          if r["r_offset"] == slot]
    name = img.elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
    check((r["r_info_type"], r["r_addend"], name) == (6, 0, "memcmp"), "GLOB_DAT memcmp")


def target():
    check(sha(NODE.read_bytes()) == SHA, "node 115 hash")
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    with NODE.open("rb") as stream:
        img = util.Image(stream)
        memcmp(img, GOT)
        result = {}
        for start, n in [(0x57F8FF0, 477), (0x51D7600, 377), (0x51D3200, 547)]:
            check(f" pc={start:016x}..{start+n:016x}" in frames, "callee FDE")
        for copy, (start, router, wrapper) in COPIES.items():
            check(f" pc={start:016x}..{start+SIZE:016x}" in frames, "SpotUser FDE")
            for call in (router, wrapper):
                check(dest(img.read(call, 5), call, 1, "e8") == start, "caller")
            result[copy] = img.read(start, SIZE)
        return result


def inspect(binary, negative):
    with binary.open("rb") as stream:
        img = util.Image(stream)
        func, = [s for s in img.tab.iter_symbols() if s.name.startswith("_ZN4send4send17h")]
        va, size = func["st_value"], func["st_size"]
        body = img.read(va, size)
        if negative:
            return body.hex()
        check(size == SIZE, "symbol extent")
        rels = [r for r in img.elf.get_section_by_name(".rela.text").iter_relocations()
                if va <= r["r_offset"] < va + size]
        rows = []
        for r, (off, kind, op, role, target_va) in zip(rels, FIELDS, strict=True):
            check((r["r_offset"] - va, r["r_info_type"]) == (off, kind), "kind or offset")
            sym = img.tab.get_symbol(r["r_info_sym"])
            base, add = sym["st_value"], r["r_addend"]
            address = dest(body, va, off, op)
            if kind == 9:
                check((sym.name, base, add) == ("memcmp", 0, -4), "linked import")
                memcmp(img, address)
            else:
                check(address == base + add + 4, "linked displacement")
                check(img.names[address].startswith("_ZN" + role + "17h"), "callee")
            rows.append(dict(offset=off, kind=kind, width=4, addend=add, symbol_value=base,
                             symbol=sym.name, role=role, rebuilt=address, destination=target_va))
        return dict(body=body.hex(), va=va, elf_sha256=sha(binary.read_bytes()), fields=rows)


def build(cfg=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        shutil.copyfile(HERE / "send.rs", folder / "send.rs")
        subprocess.run(RUST + (["--cfg", cfg] if cfg else []), cwd=folder, check=True)
        return inspect(folder / "trial", cfg == "inverted")


def compare(link, node, copy):
    start = COPIES[copy][0]
    body = bytes.fromhex(link["body"])
    check(len(body) == len(node) == SIZE, "size")
    mask = set()
    for r, (off, kind, op, role, target_va) in zip(link["fields"], FIELDS, strict=True):
        check((r["offset"], r["kind"], r["width"], r["role"]) == (off, kind, 4, role), "field")
        check(dest(body, link["va"], off, op) == r["rebuilt"], "compiler destination")
        check(dest(node, start, off, op) == target_va == r["destination"], "target destination")
        if kind == 4:
            check(r["symbol_value"] + r["addend"] + 4 == r["rebuilt"], "direct relocation")
        else:
            check((r["symbol"], r["symbol_value"], r["addend"]) == ("memcmp", 0, -4), "memcmp")
        mask.update(range(off, off+4))
    diffs = [i for i, (x, y) in enumerate(zip(body, node)) if x != y]
    check(set(diffs) <= mask, "unmasked difference")
    return diffs


def controls(link, node, copy):
    for i in range(len(node)):
        changed = bytearray(node)
        changed[i] ^= 1
        try:
            compare(link, changed, copy)
        except ValueError:
            continue
        raise ValueError(f"mutation accepted at {i}")
    changed = bytearray(node)
    struct.pack_into("<i", changed, 0x267, 0x51D7600 - (COPIES[copy][0]+0x26b))
    try:
        compare(link, changed, copy)
    except ValueError as exc:
        check(str(exc) == "target destination", "wrong reason")
        return dict(rejected_bit_flips=len(node), rejected_insert_destination="0x51d7600")
    raise ValueError("removal instead of insertion")


def measure():
    version = subprocess.check_output(RUST[:2]+["-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    nodes = target()
    rows = []
    for copy, (start, router, wrapper) in COPIES.items():
        cfg = "recording" if copy == "recording" else None
        link = build(cfg)
        check(link == build(cfg), "two-build difference")
        node = nodes[copy]
        diffs = compare(link, node, copy)
        rows.append(dict(copy=copy, start=start, end=start+SIZE, callers=[router, wrapper],
                         target_sha256=sha(node), source_body_sha256=sha(bytes.fromhex(link["body"])),
                         linked=link, differing_offsets=diffs, raw_equal=SIZE-len(diffs),
                         non_relocation_equal=SIZE-4*len(FIELDS), controls=controls(link, node, copy)))
    control = build("inverted")
    check(len(bytes.fromhex(control)) == 676, "mode control")
    return dict(component="action-dispatch", issue=3924, node_sha256=SHA, compiler=version,
                rustc=RUST, identical_builds=2, copies=rows, inverted_mode_body=control,
                inputs={p.name: sha(p.read_bytes()) for p in (HERE/"send.rs", HELPER)})


if __name__ == "__main__":
    print(HERE.name, SHA)
    record = measure()
    check(json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234) == record, "record drift")
    for row in record["copies"]:
        check((HERE / (row["copy"]+".hex")).read_text().strip() == row["linked"]["body"], "body drift")
        print(row["copy"], hex(row["start"]), "two identical links", row["linked"]["elf_sha256"])
        print(row["raw_equal"], "of 657 raw, 637 of 637 non-relocation, 5 bindings", row["controls"])
    print("inverted mode rejected", len(record["inverted_mode_body"])//2, "bytes")
