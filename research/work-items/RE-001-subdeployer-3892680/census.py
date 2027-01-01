"""Check two #115 promotions of rows that contain ordered collections."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-alloc-subdeployer-3892680-"


def load(packet):
    # Private instances for this packet's symbol and call tables.
    spec = importlib.util.spec_from_file_location("collector", HERE.parent / packet / "census.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ring = load("RE-001-ring-rows-3884c80")
bulk = load("RE-001-precompile-promote-3881700")
model, require, digest = ring.model, ring.require, ring.digest
M, D, A, R, CMP, ERR = ring.M, ring.D, ring.A, ring.R, ring.CMP, ring.ERR
P, U = ring.trees.P, ring.trees.U
C = ring.C
SET, MAP = ring.N, ring.T = 0x3892680, 0x38933f0
SS, SM = ring.SN, ring.ST = 0x64e9018, 0x64e9010
LOAD, MOVE, COPY = 0x3565200, 0x64df568, 0x64df508
ring.GOT.update({SS: 0x36e4c50, SM: 0x36e49f0})


def promotion(vec, loader, drop, small, slot, cleanup):
    return [vec, M, loader, drop, D, small, A, slot, cleanup, C, D, R, cleanup, R, C]


ring.CALLS = {
    SET: promotion(0x3dbd400, 0x358f8e0, 0x3da3f60, 0x4370b40, SS, 0x38efe70),
    MAP: promotion(0x3dcfb50, LOAD, 0x3da7270, 0x43716a0, SM, 0x38f4070),
    0x4370b40: [],
    0x43716a0: [],
    0x38efe70: [0x3da3f60, D, D, R],
    0x38f4070: [0x3da7270, D, D, R],
    0x3da3f60: [0x39094e0, 0x3935f50, R, C],
    0x36e4c50: [ERR, M, 0x3e0cdd0, D, ERR, 0x36d29c0, R, C],
    0x36e49f0: [ERR, M, 0x3e78540, 0x3da7270, D, ERR, D, R, 0x36d8f30, R, C],
}
ring.MISSES = {0x3dbd400, 0x358f8e0, 0x3dcfb50, 0x3da7270}
for root, k, v, small, drift, other in [
    (SET, "state::Deploy", "alloc::collections::btree::set::BTreeSet<state::User>", 0x4370b40, 0x3e0cdd0, 0x36d29c0),
    (MAP, "state::Key", "state::Data", 0x43716a0, 0x3e78540, 0x36d8f30),
]:
    calls = ring.CALLS[root]
    ring.names(root, k, v, calls[7], small)
    vec = f"alloc::vec::Vec<({k}, {v})>"
    ring.NAMES[calls[3]] = f"<{vec} as core::ops::drop::Drop>::drop"
    ring.NAMES[calls[8]] = ring.NAMES[other] = f"core::ptr::drop_in_place::<{vec}>"
    ring.NAMES[drift] = "core::slice::sort::stable::drift::sort::<" + ring.NAMES[small].split("::<", 1)[1]

kv = "state::User, alloc::collections::btree::set_val::SetValZST"
ring.NAMES[0x39094e0] = f"<alloc::collections::btree::map::IntoIter<{kv}>>::dying_next"
ring.NAMES[0x3935f50] = f"<{ring.trees.BT}<{kv}> as core::ops::drop::Drop>::drop"
bulk.SYMBOLS.update({LOAD: ring.NAMES[LOAD], MOVE: "memmove", COPY: "memcpy",
                     P: ring.NAMES[P], U: ring.NAMES[U], 0x34a49c0: "core::ptr::drop_in_place::<state::Data>"})
bulk.HELPERS = {LOAD: [
    M, 0x36571a0, 0x34ac270, MOVE, MOVE, COPY, MOVE, COPY, A,
    0x797cfc, 0x6465038, P, A, 0x4585c0, 0x64650b0, P, 0x797ed4, 0x64651a0, P,
    A, 0x64650c8, U, D, 0x34a49c0, C, 0x34a49c0, 0x34ac270, R, C,
]}


def caller(image, root):
    owner, guard, pc, test, args = {
        SET: (0x3cc80a0, 0x3cc81c2, 0x3cc820e, "4885c00f848f00000049837e183f0f8684000000",
              "488d7c2460488d742410"),
        MAP: (0x3cd31a0, 0x3cd3291, 0x3cd32d5, "4885c0745949837e183f7652", "488d7c2410488d742430"),
    }[root]
    raw = image.read(guard, pc+5-guard, ".text")
    require(owner <= guard and pc+5 <= image.fdes[owner] and raw.startswith(bytes.fromhex(test))
            and raw.endswith(bytes.fromhex(args+"e8")+struct.pack("<i", root-pc-5)), "caller")
    return dict(start=owner, end=image.fdes[owner], guard=guard, call=pc, raw=raw.hex())


def check_imports(image):
    ring.check_imports(image)
    elf = ELFFile(io.BytesIO(image.data))
    table = elf.get_section_by_name(".rela.dyn")
    found = {r["r_offset"]: elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name
             for r in table.iter_relocations() if r["r_offset"] in (MOVE, COPY)
             and r["r_info_type"] == 6 and not r["r_addend"]}
    require(found == {MOVE: "memmove", COPY: "memcpy"}, "bulk imports")


def inspect(directory, image, frames):
    bodies, rows = b"", []
    for root, build, control in [(SET, "dex", "short"), (MAP, "long", "fewer")]:
        objects = model.Objects(directory / build / "objects")
        unit, sym = ring.trees.function(objects, ring.NAMES[root])
        body = objects.data(unit, sym["st_shndx"])
        helpers = {}
        row = ring.compare(objects, image, frames, root, (unit, sym), helpers)
        row.update(source_offset=len(bodies), context=caller(image, root),
                   helpers={hex(k): v[1] for k, v in sorted(helpers.items())})
        bodies += body
        other = model.Objects(directory / control / "objects")
        f, s = ring.trees.function(other, ring.NAMES[root])
        alt = other.data(f, s["st_shndx"])
        row["control"] = dict(build=control, source=alt.hex())
        if root == SET:
            require(len(alt) == len(body) and [i for i, (x, y) in enumerate(zip(alt, body))
                                              if x != y] == [173] and (alt[173], body[173]) == (23, 24),
                    "nested tag count")
        else:
            row["helpers"][hex(LOAD)] = bulk.helper(objects, image, frames[LOAD])
            require(len(alt) == 1486, "eight-unit map")
        rows.append(row)
    return bodies, rows


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        # A negative source_offset points before the start of
        # bodies.bin; it was copied into the window verbatim, so the
        # delta referenced bytes that cannot exist in the source.
        require(row["source_offset"] >= 0, "source offset")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-alloc", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 alloc BTreeMap from_iter, representative ring layout",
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
    check_imports(image)
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1]
              if f["start"] in (*ring.CALLS, *ring.MISSES, LOAD)}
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
                print("miss", r["object_length"], "vs", size, "unmasked differences", r["differences"])
    print("PASS callers, imports, operands, CFI, LSDA, flips, shifts, lengths, sort redirects, Rust controls")


if __name__ == "__main__":
    main()
