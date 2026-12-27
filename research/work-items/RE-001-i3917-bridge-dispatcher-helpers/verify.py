"""Offline relocation-qualified comparison of the Bridge2 map serializer with #115.

Only the compiler-produced object is registered. Neither ELF is executed and no
linked/relocated bytes are presented as raw-equal.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3c6f090, 0x3c6f16b
COLLECT_SEQ = 0x4193a90
COMMAND = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
           "--manifest-path", str(HERE / "probe/Cargo.toml"), "--lib", "--",
           "--emit=obj", "-C", "linker-plugin-lto=no"]


def chunk(data, sec):
    return data[sec["offset"]:sec["offset"] + sec["size"]]


def cstring(table, offset):
    return table[offset:table.index(0, offset)].decode()


def build(directory):
    objects = directory / "objects"
    objects.mkdir()
    log = directory / "offline.log"
    command = COMMAND[:8] + ["--target-dir", str(directory / "build")] + COMMAND[8:]
    with log.open("wb") as output:
        subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, check=True)
    archives = list((directory / "build/release/deps").glob("libbridge_dispatcher_helpers-*.rlib"))
    require(len(archives) == 1, "root rlib count")
    subprocess.run(["ar", "x", str(archives[0])], cwd=objects, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    hits = []
    for obj in objects.glob("*.o"):
        data = obj.read_bytes()
        secs = sections(data)
        names = {s["name"]: s for s in secs}
        if ".text.map_56" not in names:
            continue
        body = chunk(data, names[".text.map_56"])
        symbols = chunk(data, names[".symtab"])
        strings = chunk(data, names[".strtab"])
        rows = []
        for offset, info, addend in struct.iter_unpack("<QQq", chunk(data, names[".rela.text.map_56"])):
            name, = struct.unpack_from("<I", symbols, (info >> 32) * 24)
            rows.append(dict(offset=offset, width=4, kind=info & 0xffffffff,
                             addend=addend, # the hash of a legacy symbol depends on the path of the clone
                             symbol=re.sub(r"17h[0-9a-f]{16}E$", "", cstring(strings, name))))
        hits.append((body, rows))
    require(len(hits) == 1, "map_56 object symbol count")
    return hits[0][0], hits[0][1], log.read_bytes(), command


def exact_extent(fdes, start, end):
    return fdes.get(start) == end


EXPECTED_README_MD_EXACT = ['# RE-001 #3917: Bridge2 dispatcher helper (`map_56`)', '', 'Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '', '## Established result', '', '`0x3c6f090..0x3c6f16b` is a complete 219-byte `.eh_frame` FDE. The Rust 1.95.0 probe reconstructs the existing MIT `L1Map` `Rows`/`Either` iterator and `collect_seq` serialization shape for 32-byte keys and 24-byte values (56-byte entries).', '', "The offline, locked, thin-LTO, 16-CGU compiler body has one PLT32 relocation at offset 206. All 215 other bytes equal the target. The relocation is the source's `collect_seq` call; the target's direct call resolves to `0x4193a90`. This is **relocation-qualified equality**, not raw equality. Only the compiler-produced `bodies.bin` is registered; no target operand is transplanted.", '', '`verify.py` authenticates the target digest, rebuilds offline, checks the exact FDE extent and object extent, resolves ELF relocation metadata, checks the direct destination, and rejects an omitted relocation mask, a non-relocation byte flip, and start/end extent corruption. `offline.log` preserves the compiler invocation output. Neither ELF is executed.', '', '`records.json` names the manifest relative to the repository and the symbol without its hash. Before 2026-12-25 it held the path of one clone, and the check failed in every other clone. The body and the relocation did not change.', '', '## Limits and remaining work', '', '- Only `0x3c6f090..0x3c6f16b` is covered. The FDE was already registered as `node115-dcopy-3c6f090` with the same compiler body but without a container reconstruction. This packet refreshes that existing record in place; it adds no bytes or windows and does not inflate a component-wide denominator. No full node equivalence claim is made.', '- The `Rows`/`Either` shape and 56-byte entry stride are established. Key/value semantics are not established by this generic body.', '- The candidate `lfd` helper `0x44f9a70..0x44f9bc2` (338 bytes) remains unmatched; the last probe was 255 bytes.', '- The candidate `r` helper `0x44f9bd0..0x44f9d67` (407 bytes) remains unmatched; the last probe was 414 bytes.', '- Nested callees (including `collect_seq`), exception/data/vtable closure, and the Bridge `identity` acceptance gate remain open. No acceptance gate is changed.', '', '## Reproduce', '', '```sh', 'python3 -B research/work-items/RE-001-i3917-bridge-dispatcher-helpers/verify.py', 'python3 -B -m unittest tests.test_bridge_i3917_dispatcher_helpers_115 -v', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact hash")
    text = next(s for s in sections(image) if s["name"] == ".text")
    target = image[text["offset"] + START - text["address"]:text["offset"] + END - text["address"]]
    fdes = {r["start"]: r["end"] for r in eh_frame_records(image)[1]}
    require(exact_extent(fdes, START, END), "target FDE extent")
    require(not exact_extent(fdes, START + 1, END), "start corruption control")
    require(not exact_extent(fdes, START, END + 1), "end corruption control")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rows, offline, command = build(Path(tmp))
    require(len(body) == END - START, "rebuilt extent")
    require(len(rows) == 1, "relocation count")
    row = rows[0]
    require(row["offset"] == 206 and row["kind"] == 4 and row["addend"] == -4, "relocation shape")
    require("collect_seq" in row["symbol"], "source collect_seq relocation")
    destination = START + row["offset"] + 4 + struct.unpack_from("<i", target, row["offset"])[0]
    require(destination == COLLECT_SEQ, "target direct-call destination")
    qualified = compare(body, target, rows)
    require(qualified["relocation_qualified"], "relocation-qualified body mismatch")
    omitted = compare(body, target, [])
    require(not omitted["raw_equal"], "omitted-mask negative control")
    flipped = bytearray(body)
    flipped[0] ^= 1
    require(not compare(bytes(flipped), target, rows)["relocation_qualified"], "byte-flip control")
    report = dict(sha256=SHA,
                  function=dict(start=hex(START), end=hex(END), length=END - START,
                                source_body_sha256=digest(body), target_body_sha256=digest(target),
                                source_kind="Rust 1.95.0 first-party L1Map iterator/Serialize rebuild",
                                relocations=rows, direct_call_destination=hex(destination),
                                object_comparison=qualified, omitted_mask_comparison=omitted,
                                negative_controls=dict(omitted_mask_rejected=True,
                                                       non_relocation_byte_flip_rejected=True,
                                                       start_extent_corruption_rejected=True,
                                                       end_extent_corruption_rejected=True)),
                  build=dict(command=COMMAND[:7] + [str((HERE / "probe/Cargo.toml").relative_to(ROOT))] + ["--target-dir", "<temporary-target-dir>"] + COMMAND[8:],
                             offline=True, locked=True, execution="compile only; neither ELF executed",
                             rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()))
    outputs = {"bodies.bin": body,
               "records.json": (json.dumps(report, indent=2) + "\n").encode()}
    for name, value in outputs.items():
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, name + " drift")
    if args.write:
        (HERE / "offline.log").write_bytes(offline)
    print(json.dumps(dict(window=report["function"]["start"] + ".." + report["function"]["end"],
                          comparison=qualified, direct_call=hex(destination),
                          negative_controls=report["function"]["negative_controls"]), indent=2))


if __name__ == "__main__":
    main()
