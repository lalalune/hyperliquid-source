"""Compare both storage paths of the margin tier clone."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-alloc-tier-clone-"


def load(packet):
    # Private instances for this packet's symbol and call tables.
    spec = importlib.util.spec_from_file_location("collector", HERE.parent / packet / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


clones = load("RE-001-ring-clones-38dd950")
trees, bulk, model = clones.trees, clones.bulk, clones.model
require, digest = trees.require, trees.digest
TREE, RING, DROP = 0x3921d90, 0x458a390, 0x38f0b50
FOLD, TAKE = 0x4509520, 0x450cd40
ROW = "u64, state::Tier"
bulk.SYMBOLS.update({
    TREE: f"{trees.CLONE}<{ROW}, alloc::alloc::Global>",
    RING: f"<alloc::collections::vec_deque::VecDeque<({ROW})> as core::clone::Clone>::clone",
    DROP: f"core::ptr::drop_in_place::<{trees.BT}<{ROW}>>"})
bulk.HELPERS[TREE] = [trees.M]*3 + trees.EDGE + trees.CAPACITY + trees.ALLOC + [
    trees.D, DROP, DROP, trees.R, trees.C]
bulk.HELPERS[RING] = [clones.ERR, trees.M, clones.RESERVE, clones.MOVE, clones.COPY,
                      TAKE, FOLD, FOLD, clones.ERR, trees.D, trees.R]


def inspect(directory, image, frames):
    objects = model.Objects(directory / "tier" / "objects")
    for dest, method in [(FOLD, "fold"), (TAKE, "try_fold")]:
        prefix = (f"<alloc::collections::vec_deque::iter::Iter<({ROW})> as "
                  f"core::iter::traits::iterator::Iterator>::{method}::")
        name, = {n for n in objects.names.values() if n.startswith(prefix) and "::write_iter<" in n}
        bulk.SYMBOLS[dest] = name
    root = clones.compare(objects, image, frames, TREE)
    ring = clones.compare(objects, image, frames, RING)
    branch = image.read(0x38b4d06, 0x38b4d4c-0x38b4d06, ".text")
    require(image.fdes[0x38b4cb0] == 0x38b4e11 and branch.startswith(bytes.fromhex(
        "31c0493b0424713349837c2418007450498b7424084885f60f84b2000000498b5424104889e7")),
            "caller guard")
    for pc, target in [(0x38b4d2c, TREE), (0x38b4d47, RING), (0x3921dc2, TREE), (0x3921eaf, TREE)]:
        require(image.read(pc, 5, ".text") == b"\xe8"+struct.pack("<i", target-pc-5), "direct call")
    root["context"] = dict(start=hex(0x38b4cb0), end=hex(0x38b4e11), branch=branch.hex())
    root["helpers"] = {hex(RING): ring, hex(DROP): clones.miss(objects, image, DROP, 849)}
    other = model.Objects(directory / "control" / "objects")
    root["control"] = clones.miss(other, image, TREE, 980)
    root["source_offset"] = 0
    return bytes.fromhex(root.pop("source")), [root]


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    seen_starts = set()
    for i, row in enumerate(records):
        start = row["start"]
        if start in seen_starts:
            raise ValueError('duplicate window start %#x' % start)
        seen_starts.add(start)
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc BTreeMap clone_subtree, representative margin tier layout",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, applicable LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    clones.ring.check_imports(image)
    clones.check_imports(image)
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1]
              if f["start"] in (TREE, RING)}
    bodies, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (bodies, rows), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(bodies))
    for row in rows:
        for r in [row, *row["helpers"].values()]:
            size = r["end"]-r["start"]
            print(hex(r["start"]), hex(r["end"]), end=" ")
            if "unwind" in r:
                print("FDE", hex(r["unwind"]["fde"]), "raw", r["raw_equal"], "/", size, "outside", r["outside"])
            else:
                print("miss", r["object_length"], "vs", size)
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, self calls, Rust control")


if __name__ == "__main__":
    main()
