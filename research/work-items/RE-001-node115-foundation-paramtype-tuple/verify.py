"""Follow the two #115 ethabi tuple cleanup edges from independently built Rust objects."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DISPLAY_PACKET = HERE.parent / "RE-001-node115-foundation-paramtype-display"
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]

from elftools.elf.elffile import ELFFile

from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from byte_progress import digest, require
from x86_115 import Image
from trace_tuple import WRITER, COLLECT, COMPLETE, PARTIAL, exercise

parent = runpy.run_path(str(DISPLAY_PACKET / "replay.py"))
DISPLAY = 0x16A1660
WRITER_ROLE = "<Writer>::write_for_abi"
DROP_ROLE = "drop_in_place::<Vec<String>>"
FROM_ITER = ("<Vec<String> as SpecFromIterNested<String, Map<Iter<ParamType>, "
             "<Writer>::write_for_abi::{closure#0}>>>::from_iter")
# Addresses are caller-specific. Two compiled copies can have the same unplaced body.
BODIES = {DISPLAY: ("display", 139), WRITER: ("writer", 1137), COLLECT: ("collect", 314),
          PARTIAL: ("drop", 124), COMPLETE: ("drop", 124)}


def one(models, role):
    matches = [m for m in models if m["role"] == role]
    require(len(matches) == 1, f"expected one {role}")
    return matches[0]


def section_evidence(build, model):
    """Resolve the LSDA and any Vec<String> cleanup within the caller's object."""
    body = bytes.fromhex(model["body"])
    found = []
    for path in (build / "objects").glob("*.o"):
        if body not in path.read_bytes():
            continue
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for sec in obj.iter_sections():
                if not sec.name.startswith(".text.") or sec.data() != body:
                    continue
                table = ".gcc_except_table." + sec.name.removeprefix(".text.")
                require(obj.get_section_by_name(".rela" + table) is None, "relocated LSDA")
                drop = None
                if model["role"] in (WRITER_ROLE, FROM_ITER):
                    # A second 134-byte specialization in these builds has the same demangled
                    # name. Resolve the actual PLT32 operand, including section-symbol calls.
                    field, = [f for f in model["fields"] if f.get("role") == DROP_ROLE]
                    rel = obj.get_section_by_name(".rela" + sec.name)
                    symtab = obj.get_section(rel["sh_link"])
                    r, = [r for r in rel.iter_relocations() if r["r_offset"] == field["offset"]]
                    require((r["r_info_type"], r["r_addend"]) == (4, -4), "cleanup relocation")
                    sym = symtab.get_symbol(r["r_info_sym"])
                    dest = sym["st_shndx"]
                    require(isinstance(dest, int) and sym["st_value"] == 0, "local cleanup definition")
                    func, = [s for s in symtab.iter_symbols() if s["st_shndx"] == dest
                             and s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0]
                    require("13drop_in_place" in func.name and "3vec3Vec" in func.name and
                            "6string6String" in func.name and func["st_size"] == 124, "typed cleanup")
                    drop = obj.get_section(dest).data().hex()
                found.append((obj.get_section_by_name(table).data().hex(), drop))
    require(len(found) == 1, "ambiguous compiler LSDA")
    return found[0]


def extract(build, proof, writer, image):
    display, models = parent["model_of"](build)
    require(display == proof["model"] and one(models, WRITER_ROLE) == writer, "16-unit build")
    collect = one(models, FROM_ITER)
    writer_lsda, complete = section_evidence(build, writer)
    collect_lsda, partial = section_evidence(build, collect)
    require(complete == partial, "different cleanup code")
    drop = one([m for m in models if m["body"] == complete], DROP_ROLE)
    models = dict(display=display, writer=writer, collect=collect, drop=drop)
    return dict(target_sha256=parent["SHA"], collect=collect, drop=drop,
                display_lsda=section_evidence(build, display)[0],
                writer_lsda=writer_lsda, collect_lsda=collect_lsda,
                bindings={name: bindings(image, addr, models[name]) for addr, (name, _) in BODIES.items()})


def bindings(image, start, model):
    """Keep each displacement destination as well as the referent of an indirect call."""
    code = image.read(start, BODIES[start][1], ".text")
    out = []
    for f in model["fields"]:
        off, kind = f["offset"], f["kind"]
        disp, = struct.unpack_from("<i", code, off)
        target = start + off + 4 + disp
        require(kind in (2, 4, 9) and f["addend"] == -4, "unexpected displacement")
        entry = [off, target]
        if kind == 9:
            require(target in image.relative, "missing relative pointer")
            entry.append(image.relative[target])
        out.append(entry)
    return out


def caller(image, row):
    """Verify the first argument in the existing field declaration collector."""
    entry = HERE.parent / "RE-010-node115-action-signer-entry" / "records.json"
    start = 0x16A0FF0
    r, = [r for r in json.loads(entry.read_bytes())["records"] if r["start"] == start]
    code = image.read(start, 347, ".text")
    require(r["end"] == image.fdes[start] == start + len(code)
            and digest(code) == r["target_body_sha256"], "field collector")
    refs = {f["offset"]: f for f in r["relocations"]}
    for off, address in ((155, DISPLAY), (177, 0x16A22C0), (194, 0x444A44)):
        displacement, = struct.unpack_from("<i", code, off)
        require(start + off + 4 + displacement == refs[off]["destination"] == address,
                "collector formatter or template")
    require(refs[155]["callee"]["sha256"] == row["target_body_sha256"]
            and image.read(0x444A44, 5, ".rodata") == b"\xc0\x01 \xc0\0", "field declaration")


def verify(facts, proof, writer, image):
    require(facts["target_sha256"] == proof["target_sha256"] == parent["SHA"], "node identity")
    parent["recheck"](proof, image)
    row, = proof["records"]
    caller(image, row)
    models = dict(display=proof["model"], writer=writer, collect=facts["collect"], drop=facts["drop"])
    secs = sections(image.data)
    fdes = {r["start"]: r for r in eh_frame_records(image.data, secs)[1] if r["start"] in BODIES}
    sites, counts = [], {}
    for start, (name, size) in BODIES.items():
        m = models[name]
        code = image.read(start, size, ".text")
        r = fdes[start]
        require(r["end"] == start + size and len(m["body"]) == 2*size, "wrong FDE")
        require(all(bytes.fromhex(m["body"])[f["offset"]:f["offset"]+4] == bytes(4) for f in m["fields"]),
                "unplaced displacement")
        require(parent["match"](m, code, start, image) is not None, f"code or data mismatch at {start:#x}")
        require(bindings(image, start, m) == facts["bindings"][name], "operand or destination")
        raw = sum(a == b for a, b in zip(bytes.fromhex(m["body"]), code))
        # The collector's short forward displacement has two high zero bytes.
        expected = {"display": (111, 111), "writer": (961, 961), "collect": (288, 286), "drop": (116, 116)}
        require((raw, size - 4*len(m["fields"])) == expected[name], "raw or fixed count")
        if name == "drop":
            require(r["lsda"] is None and m["role"] == DROP_ROLE, "drop function")
            continue
        table = bytes.fromhex(facts[name + "_lsda"])
        require(len(table) == {"writer": 52, "display": 16, "collect": 20}[name] and
                image.read(r["lsda"], len(table), ".gcc_except_table") == table, "LSDA bytes")
        calls = parse_lsda(image.data, secs, r)
        counts[name] = len(calls)
        sites.extend(calls)
    require(counts == dict(display=3, writer=8, collect=3), "cleanup region count")
    for name, at in (("writer", 599), ("writer", 691), ("collect", 168), ("display", 26)):
        require([at, 0x64E2158, WRITER] in facts["bindings"][name], "shared writer slot")
    require(writer["role"] == WRITER_ROLE and facts["collect"]["role"] == FROM_ITER,
            "tuple specialization")
    for name, off, dest in (("writer", 1049, COMPLETE), ("collect", 302, PARTIAL)):
        field, = [f for f in models[name]["fields"] if f["offset"] == off]
        require(field["role"] == DROP_ROLE and [off, dest] in facts["bindings"][name], "drop edge")
    return exercise(Image(image.data), sites)


def inputs():
    image = parent["base"].readers.Image()
    proof = json.loads((DISPLAY_PACKET / "records.json").read_bytes())
    writer = json.loads((DISPLAY_PACKET / "writer-models.json").read_bytes())["16"]
    return proof, writer, image


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, help="16-unit ParamType build directory")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = HERE / "tuple.json"
    proof, writer, image = inputs()
    if args.write:
        require(args.build is not None, "--write requires a compiler build")
        facts = extract(args.build, proof, writer, image)
    else:
        facts = json.loads(path.read_bytes())
        if args.build:
            require(facts == extract(args.build, proof, writer, image), "tuple object drift")
    trace = verify(facts, proof, writer, image)
    if args.write:
        path.write_text(json.dumps(facts, indent=2) + "\n")
    print("Linux x86-64 node #115", facts["target_sha256"], "compiler replay", bool(args.build))
    for addr, (name, size) in BODIES.items():
        count = len(facts["bindings"][name])
        print(f"{addr:#x} {name} {size} bytes, {size-4*count} fixed, {count} fields")
    print("0x169c3dd -> 0x169c740 partial, 0x169d468 -> 0x169cb60 complete")
    print("Tuple cases", trace)


def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


if __name__ == "__main__":
    main()
