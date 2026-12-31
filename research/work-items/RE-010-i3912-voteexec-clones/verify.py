"""Rebuild and compare the second VoteGlobal EE deque iterator, including its caller."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "vote_queue", HERE.parent / "RE-010-i3912-voteexec-queue/verify.py")
queue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(queue)
dispatch = queue.dispatch
uw = queue.unwind
from byte_progress import compare, digest, require

REL = HERE.relative_to(dispatch.ROOT).as_posix()
FOLD, DEQUE, CALLBACK, VECTOR = 0x4fdbd10, 0x5845e40, queue.START, 0x5b40120
# Compiler symbols select the complete object members before looking at the target.
ROLES = {
    FOLD: ("fold.bin", 4, "8Iterator8try_fold", "6cloned", "4take", "9enumerate", "10write_iter"),
    DEQUE: ("deque.bin", 4, "8VecDequeNtNt", "5alloc11collections9vec_deque", "5Clone5clone"),
    CALLBACK: ("snapshot.bin", 4, "8call_mut", "5FnMut", "9enumerate", "10write_iter"),
    VECTOR: ("vector.bin", 16, "5alloc3vecINt", "5Clone5clone"),
}


def identify(obj, start):
    _, _, token, *others = ROLES[start]
    return [(name, i, size) for name, i, size in queue.functions(obj, token)
            if all(t in name for t in [*others, "9voteclone5queue4Item"])]


def extract(build):
    out = {}
    for units in (4, 16):
        members = sorted((build / str(units)).glob("voteclone.voteclone.*.rcgu.o"))
        require(1 <= len(members) <= units, "codegen unit count")
        for file in members:
            data = file.read_bytes()
            obj = uw.Object(data)
            for start, (name, n, *_) in ROLES.items():
                if units == n and identify(obj, start):
                    require(name not in out, "ambiguous source member")
                    out[name] = data
    require(set(out) == {r[0] for r in ROLES.values()}, "missing object")
    return out


def location(obj, index, rel):
    require([(r["offset"], r["kind"], r["addend"]) for r in rel] ==
            [(1280, 2, -4), (1286, 9, -4)], "try_fold compiler fields")
    require(rel[1]["symbol"].endswith("11panic_const24panic_const_add_overflow"),
            "source addition-overflow panic")
    loc = obj.syms[obj.relocations(index)[1280][1]][2]
    require(obj.section(loc) == struct.pack("<QQII", 0, len(queue.PATH), 141, 17),
            "source Location")
    (at, (kind, sym, add)), = obj.relocations(loc).items()
    require((at, kind, add) == (0, 1, 0) and
            obj.section(obj.syms[sym][2]).startswith(queue.PATH.encode()), "Location path")


def destinations(start, target, rel):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0]
            for r in rel]


def match(image, body, target, rel):
    result = compare(body, target, rel)
    require(result["relocation_qualified"], "outside compiler fields")
    dest = destinations(FOLD, target, rel)
    require(dest == [0x64a0dc8, 0x64df520], "wrong destination")
    loc, slot = dest
    require(image.label(loc) == queue.PATH and image.read(loc+16, 8) == struct.pack("<II", 141, 17),
            "target Location")
    require(image.rela[slot] == queue.PANIC, "target panic slot")
    panic = image.body(queue.PANIC)
    text = queue.PANIC + 14 + struct.unpack_from("<i", panic, 10)[0]
    require(panic[7:10] == bytes.fromhex("488d3d") and
            image.read(text, 28) == b"attempt to add with overflow", "target panic text")
    return result, dict(location=loc, path=queue.PATH, line=141, column=17,
                        slot=slot, panic=queue.PANIC, message=text)


def evidence(image, objects):
    elf = uw.Image(image.data, uw.TARGET_NAMES)
    rows = {}
    for start, (file, units, *_) in ROLES.items():
        obj = uw.Object(objects[file])
        (name, i, size), = identify(obj, start)
        body, target, rel = obj.section(i), image.body(start), queue.fields(obj, i)
        require(len(target) == len(body) == size, "FDE/STT_FUNC size")
        if start == FOLD:
            location(obj, i, rel)
            result, refs = match(image, body, target, rel)
        else:
            result = compare(body, target, rel)
            require(result["relocation_qualified"], "caller control disagreement")
            refs = destinations(start, target, rel)
        source, captured = obj.frame(i, 0), elf.frame(start)
        require(uw.differences(source, captured) == [], "unwind drift")
        rows[start] = dict(start=start, end=start+size, source=file, units=units, function=name,
                           source_offset=obj.sh[i][4], source_length=size, source_body_sha256=digest(body),
                           target_body_sha256=digest(target), target_hex=target.hex(), comparison=result,
                           fde=captured["fde"], cie=captured["cie_va"], relocations=rel, references=refs,
                           unwind={k: v.hex() if isinstance(v, bytes) else json.loads(json.dumps(v, sort_keys=True))
                                   for k, v in source.items() if k in uw.FIELDS})
    parent = rows[DEQUE]
    expected = [0x64df498, 0x64df480, 0x5963a10, 0x64df568, 0x64df508, FOLD,
                CALLBACK, CALLBACK, CALLBACK, CALLBACK, 0x64df498, 0x57d7ff0, dispatch.UNWIND, 0x64df4c0]
    require(parent["references"] == expected, "parent relocation destinations")
    for r, address in zip(parent["relocations"], expected):
        if address in (FOLD, CALLBACK):
            require(r["kind"] == 4 and r["addend"] == -4 and r["symbol"] == rows[address]["function"]
                    and image.body(DEQUE)[r["offset"]-1] == 0xe8, "parent to iterator calls")
    snapshot = uw.Object(objects[ROLES[CALLBACK][0]])
    (_, index, _), = queue.functions(snapshot, "8snapshot")
    source_edges = [r["symbol"] for r in queue.fields(snapshot, index)[:2]]
    require(source_edges == [rows[VECTOR]["function"], rows[DEQUE]["function"]], "snapshot edges")
    require(image.read(0x55ed4d3, 7) == bytes.fromhex("498db648370000") and
            image.read(0x55ed630, 7) == bytes.fromhex("488db360370000"), "EE state sources")
    require(image.read(0x4fdbe39, 2) == image.read(0x4fdc09d, 2) == bytes.fromhex("ff10"),
            "two dynamic clone sites")
    return dict(records=[rows[FOLD]], controls=[rows[x] for x in (DEQUE, CALLBACK, VECTOR)],
                target_sha256=dispatch.SHA, object_sha256={k: digest(v) for k, v in objects.items()},
                source_sha256={p.name: digest(p.read_bytes()) for p in
                               [HERE / "clone.rs", queue.HERE / "queue.rs", HERE / "Cargo.lock"]},
                snapshot=source_edges, target_edges=queue.target_callers(image))


def candidate(record):
    row, = record["records"]
    path = f"{REL}/records.json"
    return dict(schema_version=1, windows=[dict(
        id="node115-i3912-voteexec-try-fold-4fdbd10", target="node115", component="action-wire",
        dependency="rust-core", start=row["start"], end=row["end"],
        label="core Cloned::try_fold in VoteGlobal EE 192-byte VecDeque snapshot",
        target_body_sha256=row["target_body_sha256"],
        source=dict(path=f"{REL}/fold.bin", encoding="binary", offset=row["source_offset"],
                    length=row["source_length"], body_sha256=row["source_body_sha256"]),
        source_kind="rustc 1.95.0 sysroot monomorphization for reconstructed EE queue",
        boundary_basis="Whole #115 FDE and rustc STT_FUNC with equal unwind and resolved ELF RELAs",
        evidence=path, relocations=dict(path=path, pointer=["records", 0, "relocations"]))])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    if args.write:
        require(args.build is not None, "regeneration requires a build")
    objects = (extract(args.build) if args.build else
               {r[0]: (HERE / r[0]).read_bytes() for r in ROLES.values()})
    image = dispatch.Target(dispatch.NODE.read_bytes())
    record = evidence(image, objects)
    if args.write:
        for file, data in objects.items():
            (HERE / file).write_bytes(data)
        (HERE / "records.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    require(record == json.loads((HERE / "records.json").read_text()), "comparison drift")
    for file, data in objects.items():
        require(data == (HERE / file).read_bytes(), "object drift")
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(record), separators=(",", ":"), sort_keys=True) + "\n")
    print("candidate 4fdbd10 length 1290 raw 1282 other 1282/1282 fields 2 unwind equal")
    print("controls 5845e40 561b850 5b40120, source and target edges verified")


if __name__ == "__main__":
    main()
