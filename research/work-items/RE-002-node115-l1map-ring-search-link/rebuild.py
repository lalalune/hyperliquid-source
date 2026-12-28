"""Place the licensed Rust alloc byte-key search method using its named memcmp import."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-node115-l1map-ring-search"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rebuild(output):
    prior = runpy.run_path(str(PRIOR / "compare.py"))
    census = runpy.run_path(str(prior["CENSUS"]))
    image, sections, _ = census["load_target"]()
    require = prior["require"]
    require(digest(image) == NODE_SHA, "node #115 SHA-256")
    _, fdes, _ = prior["fde_extents"](image)
    extents = {row["start"]: row for row in fdes if row["section"] == ".text"}
    edges = prior["callers"](image, extents)
    edge, = (row for row in edges if row["role"] == "bytes20")
    start = int(edge["search"], 16)
    end = extents[start]["end"]
    native = prior["read_va"](image, start, end - start)
    memcmp = prior["imported_slot"](image, sections)

    with tempfile.TemporaryDirectory() as tmp:
        build = Path(tmp)
        methods, _ = prior["build_methods"](census, build)
        section, unlinked, fields, _, _ = methods["bytes20"]
        require(len(native) == len(unlinked) == 459 and len(fields) == 5, "method and GOT extents")

        def link(slot):
            layout = build / "layout.ld"
            layout.write_text(
                f"SECTIONS {{\n .text {start:#x} : {{ *({section}) }}\n"
                f" .got {slot:#x} : {{ *(.got) }}\n"
                " /DISCARD/ : { *(.text*) *(.eh_frame*) }\n}\n"
            , encoding="utf-8")
            linked = build / "search.so"
            subprocess.run(["ld", "-shared", "-T", layout, build / "method.o",
                            "-o", linked], check=True)
            elf = linked.read_bytes()
            secs = prior["sections"](elf)
            require(prior["imported_slot"](elf, secs) == slot, "linked memcmp GLOB_DAT")
            text, = (entry for entry in secs if entry["name"] == ".text")
            require(text["address"] == start and text["size"] == end - start, "linked section extent")
            return elf[text["offset"]:text["offset"] + text["size"]]

        body = link(memcmp)
        require(body == native, "raw source/target mismatch")
        shifted = link(memcmp + 8)
        require(shifted != native and all(
            shifted[f["offset"]:f["offset"] + 4] != native[f["offset"]:f["offset"] + 4]
            for f in fields), "adjacent GOT slot must break every source relocation")

    result = dict(target_sha256=NODE_SHA, entry=edge["entry"], start=start, end=end,
                  memcmp_glob_dat=hex(memcmp), source_symbol=section.removeprefix(".text."),
                  relocation_offsets=[f["offset"] for f in fields],
                  unlinked_sha256=digest(unlinked), unlinked_equal=sum(a == b for a, b in zip(unlinked, native)),
                  raw_equal=len(body), linked_sha256=digest(body), shifted_slot_sha256=digest(shifted))
    output.mkdir(parents=True, exist_ok=True)
    (output / "linked.bin").write_bytes(body)
    (output / "comparison.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    rebuild(parser.parse_args().output)
