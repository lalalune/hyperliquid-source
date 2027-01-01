"""Check four #115 ring promotions with different insertion sort loops."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = "node115-alloc-event-promote-388ce10-"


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
ACCOUNT, EVENT = ring.N, ring.T = 0x388b2b0, 0x388ce10
SA, SE = ring.SN, ring.ST = 0x64e9488, 0x64e8fb8
LOAD = 0x3542b60
MOVE, COPY = 0x64df568, 0x64df508
ring.GOT.update({SA: 0x3701250, SE: 0x36e1c00})
ring.CALLS = {
    ACCOUNT: [0x3dcad40, M, LOAD, D, 0x4376510, A, SA, D, R],
    EVENT: [0x3dd8520, M, 0x353ed40, D, 0x4362b10, A, SE, D, R],
    0x4376510: [CMP],
    0x4362b10: [CMP, CMP],
    0x3701250: [ERR, M, 0x3e24300, D, ERR, R, D, R],
    0x36e1c00: [ERR, M, 0x3e9c4c0, D, ERR, D, R],
}
ring.MISSES = {0x3dcad40, 0x3dd8520, 0x353ed40}
ring.names(ACCOUNT, "state::Account", "u64", SA, 0x4376510)
ring.names(EVENT, "state::EventId", "state::Deposit", SE, 0x4362b10)
ring.NAMES[0x4362b10] = ring.NAMES[0x4362b10].replace("insertion_sort_shift_left", "insert_tail")
for drift, small in [(0x3e24300, 0x4376510), (0x3e9c4c0, 0x4362b10)]:
    ring.NAMES[drift] = "core::slice::sort::stable::drift::sort::<" + ring.NAMES[small].split("::<", 1)[1]

bulk.SYMBOLS.update({LOAD: ring.NAMES[LOAD], MOVE: "memmove", COPY: "memcpy",
                     P: ring.NAMES[P], U: ring.NAMES[U]})
bulk.HELPERS = {LOAD: [M, M, M, D, MOVE, MOVE, COPY, COPY, MOVE, COPY,
                      A, 0x797cfc, 0x6465038, P, 0x797ed4, 0x64651a0, P,
                      A, 0x4585c0, 0x64650b0, P, A, 0x64650c8, U, D, D, R]}


# Follow the separate local vector glue used by the collector. The drift
# entry's cleanup has the same symbol spelling but another destination.
votes = load("RE-001-ring-rows-3884c80")
PROPOSAL = votes.N = 0x388c290
SV = votes.SN = 0x64e90b0
C = votes.C
votes.GOT[SV] = 0x36e7de0
votes.CALLS = {
    PROPOSAL: [0x3dd19b0, M, 0x3590a10, D, 0x4370430, A, SV,
               0x38ebdd0, C, 0x38ebdd0, R, C],
    0x38ebdd0: [0x3d95770, D, 0x3d95770, D, R, C],
    0x3d95770: [D, D, D, 0x3908d80],
    0x36e7de0: [ERR, M, 0x3e3a9f0, D, ERR, 0x36cee50, R, C],
}
votes.MISSES = {0x3dd19b0, 0x3590a10, 0x3908d80}
votes.names(PROPOSAL, "state::Hash", "state::Proposal", SV, 0x4370430)
votes.NAMES.update({
    0x38ebdd0: votes.NAMES[votes.GLUE],
    0x36cee50: votes.NAMES[votes.GLUE],
    0x3d95770: "core::ptr::drop_in_place::<(state::Hash, state::Proposal)>",
    0x3908d80: "<alloc::collections::btree::map::IntoIter<state::User, state::Vote>>::dying_next",
    0x3e3a9f0: "core::slice::sort::stable::drift::sort::<" + votes.NAMES[0x4370430].split("::<", 1)[1],
})
bulk.SYMBOLS.update({0x4370430: votes.NAMES[0x4370430], CMP: "memcmp"})
bulk.HELPERS[0x4370430] = [COPY, CMP, CMP]


OPTIONAL = votes.T = 0x3895e10
SO = votes.ST = 0x64e94b8
votes.GOT[SO] = 0x37029f0
votes.CALLS.update({
    OPTIONAL: [0x3dd0450, M, 0x3596350, D, 0x43721f0, A, SO, 0x38ed270, R],
    0x43721f0: [],
    0x38ed270: [D, D],
    0x37029f0: [ERR, M, 0x3e7d590, D, ERR, 0x36d06a0, R],
})
votes.MISSES.add(0x3dd0450)
votes.names(OPTIONAL, "u64", "state::Payload", SO, 0x43721f0)
cleanup = "core::ptr::drop_in_place::<alloc::vec::Vec<(u64, state::Payload)>>"
votes.NAMES.update({
    0x38ed270: cleanup, 0x36d06a0: cleanup,
    0x3e7d590: "core::slice::sort::stable::drift::sort::<" + votes.NAMES[0x43721f0].split("::<", 1)[1],
})
bulk.SYMBOLS[0x3596350] = votes.NAMES[0x3596350]
bulk.HELPERS[0x3596350] = [
    D, M, M, M, D, D, MOVE, MOVE, COPY, COPY, MOVE, COPY,
    0x797cfc, 0x6465038, P, A, 0x797ed4, 0x64651a0, P, A, 0x4585c0, 0x64650b0, P,
    A, 0x64650c8, U, D, D, 0x34a8f70, R,
]


def caller(image, root):
    owner, guard, pc, test, args = {
        PROPOSAL: (0x3cd9ee0, 0x3cd9fef, 0x3cda03c, "4885c00f95c1488b75184883fe40400f93c74084f97456",
                   "488dbc24e0000000488d742430"),
        OPTIONAL: (0x3cd82a0, 0x3cd84a5, 0x3cd84f4, "4885c00f95c1498b76184883fe40400f93c74084f90f8493000000",
                   "488d7c2460488d742410"),
        ACCOUNT: (0x3c37ae0, 0x3c37d87, 0x3c37ddb, "4885c00f84b000000048837c24203f0f86a4000000",
                  "488dbc2428010000488d742460"),
        EVENT: (0x3ccbbb0, 0x3ccbd11, 0x3ccbd5d, "4885c00f849b00000049837f183f0f8690000000",
                "488d7c2460488d742410"),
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
    for root, build, control in [
            (ACCOUNT, "account", "boolean"), (PROPOSAL, "votes", "fewer"), (EVENT, "bridge", "extra"),
            (OPTIONAL, "optional", "plain")]:
        probe = votes if root in (PROPOSAL, OPTIONAL) else ring
        objects = model.Objects(directory / build / "objects")
        unit, sym = ring.trees.function(objects, probe.NAMES[root])
        body = objects.data(unit, sym["st_shndx"])
        helpers = {}
        row = probe.compare(objects, image, frames, root, (unit, sym), helpers)
        row.update(source_offset=len(bodies), context=caller(image, root),
                   helpers={hex(k): v[1] for k, v in sorted(helpers.items())})
        bodies += body
        other = model.Objects(directory / control / "objects")

        def emitted(address):
            f, s = ring.trees.function(other, probe.NAMES[address])
            return other.data(f, s["st_shndx"])

        alt = emitted(root)
        row["control"] = dict(build=control, source=alt.hex())
        if root == OPTIONAL:
            row["helpers"]["0x3596350"] = bulk.helper(objects, image, frames[0x3596350])
            require(len(alt) == len(body) and [i for i, (x, y) in enumerate(zip(alt, body))
                                              if x != y] == [176] and (alt[176], body[176]) == (1, 2),
                    "optional capacity control")
        elif root == PROPOSAL:
            row["helpers"]["0x4370430"] = bulk.helper(objects, image, frames[0x4370430])
            require(len(alt) == 1066, "six-unit proposal")
        elif root == ACCOUNT:
            loader = bulk.helper(objects, image, frames[LOAD])
            row["helpers"][hex(LOAD)] = loader
            wrong = emitted(LOAD)
            require(alt == body and len(wrong) == 2223, "boolean control")
            row["control"]["bulk"] = wrong.hex()
        else:
            require(len(alt) == len(body) and [i for i, (x, y) in enumerate(zip(alt, body))
                                              if x != y] == [192] and (alt[192], body[192]) == (8, 7),
                    "event count control")
        rows.append(row)
    return bodies, rows


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        if row["end"] <= start:
            raise ValueError("window end %#x not after start %#x" % (row["end"], start))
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
              if f["start"] in (*ring.CALLS, *ring.MISSES, LOAD, *votes.CALLS, *votes.MISSES, 0x4370430, 0x3596350)}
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
