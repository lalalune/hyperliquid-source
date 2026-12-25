"""RE-002 #11387. Tokio estimate task, static post-ThinLTO comparison. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS / "RE-011-i3922-task-release"))
from release import (CALL, EST, CELL, STAGE, TABLES, SLOTS, CANCEL, DONE, SLOTS_GOT,
                     RESUME, constant, edges, module, place)
from spawn import (DOC, EDGES, TRAILER, ROLES, byte_progress, check_plt, digest,
                   direct, local, measure, name, readers, require, unwind)

A = CELL[EST]
ST, READ, WORK, API = STAGE[EST], SLOTS[EST][3], 0x2ac5c70, 0x2ab9db0
DEALLOC, ABORT, SHUTDOWN = [SLOTS[EST][j] for j in (2, 5, 6)]
EXPECTED = {A: EDGES[A], DEALLOC: EDGES[DEALLOC], ABORT: edges(EST, ABORT),
            SHUTDOWN: edges(EST, SHUTDOWN), READ: edges(EST, READ),
            ST: [0x64df4a0, 0x452990, WORK, API, 0x64df4a0, RESUME]}
LOCAL = {WORK: "::<probe::jobs::Estimate>", API: "::<probe::Api>",
         A: "::core::Cell<", STAGE[EST]: "::core::Stage<", TRAILER: "::core::Trailer>",
         CANCEL[EST]: "::cancel_task::<", DONE[EST]: ">::complete"}
JOB = "probe::estimate::{closure#0}"
MODEL = ITEMS / "RE-011-i3922-task-stages"
CENSUS = ITEMS / "RE-002-i3929-harness-same-extent-census"


def functions(directory, part):
    for p in sorted(directory.glob("probe.probe.*.rcgu.o")):
        obj = unwind.Object(p.read_bytes())
        for f in obj.functions():
            if part in name(f[0][0]) and JOB in name(f[0][0]):
                yield obj, *f


def callbacks(obj, image):
    shim, = [f for f in obj.functions() if "spawn_blocking" in f[0][0]]
    require(JOB in name(shim[0][0]) and shim[-1] == 952, "spawn shim")
    k, i, add = obj.relocations(shim[1])[shim[2]+378]
    sec, pos = obj.syms[i][2:4]
    require((k, pos, add) == (2, 0, -4), "table reference")
    base = TABLES[EST]
    data = obj.section(sec)
    require(data == image.read(base, 80, ".data.rel.ro") ==
            bytes(56)+struct.pack("<QQQ", 656, 32, 48), "table layout")
    fields = obj.relocations(sec)
    require(set(fields) == set(range(0, 56, 8)), "slot offsets")
    slots, funcs = [], {}
    for j, (a, role) in enumerate(zip(SLOTS[EST], ROLES, strict=True)):
        k, i, add = fields[8*j]
        require((k, add, image.relative[base+8*j]) == (1, 0, a), "slot")
        f = funcs[a] = local(obj, i)
        symbol = name(f[1][0])
        require(symbol.startswith("tokio::runtime::task::raw::"+role+"::<") and
                (j == 1 or JOB in symbol), "task specialization")
        slots.append(dict(offset=8*j, address=a, symbol=symbol, object_size=f[-1],
                          target_size=image.fdes[a]-a))
    return funcs, dict(address=base, data=data.hex(), slots=slots, shim_bytes=shim[-1])


def check_row(f, a, image, target, objects, constants, helpers, cell):
    o, names, sec, pos, size = f
    row, body, code = measure(f, a, image, target)
    lsda = ELFFile(io.BytesIO(o.data)).get_section_by_name(".gcc_except_table."+names[0]).data()
    require(lsda == image.read(row["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
    row.update(lsda_hex=lsda.hex(), cfa=target.frame(a)["cfa"].hex())
    fields = row["relocations"]
    for r, dst in zip(fields, EXPECTED[a], strict=True):
        k, i, add = o.relocations(sec)[pos+r["offset"]]
        require(add == -4, "addend")
        sym = o.text(o.syms[i][0])
        label = name(sym)
        if dst in LOCAL:
            child = local(o, i)
            label = name(child[1][0])
            require(k == 4 and LOCAL[dst] in label and (dst in (TRAILER, API, WORK) or JOB in label),
                    "local role")
            if dst == A:
                require(child[2:] == cell[2:] and child[0].data == cell[0].data, "different cell")
            info = dict(symbol=label, object_size=child[-1], target_size=image.fdes[dst]-dst,
                        object_sha256=digest(o.body(*child[2:])[0]))
            require(helpers.setdefault(hex(dst), info) == info, "local alias")
        elif dst == RESUME:
            require(k == 4 and label == "_Unwind_Resume", "PLT")
        elif dst in SLOTS_GOT:
            addr, expected = SLOTS_GOT[dst]
            require(k == 9 and label == expected, "GOT name")
            if addr is None:
                require(image.imports[dst] == label, "import")
            else:
                require(image.relative[dst] == addr, "GOT address")
            r["got_target"] = addr
        else:
            require(k == 2 and dst in (0x94cff5, 0x64c5f20, 0x452990, 0x6068d2, 0x644a460), "PC32")
            if dst == 0x452990:
                # pcmpeqb reads one 16-byte element from a merged constant section.
                sh, start = o.syms[i][2:4]
                data = o.section(sh)[start:start+16]
                require(a == ST and r["offset"] == 112 and body[108:112] == bytes.fromhex("660f7405")
                        and data == image.read(dst, 16, ".rodata"), "SIMD constant")
                item = dict(hex=data.hex())
            else:
                item = constant(objects, o, i, sym, dst, image)
            require(constants.setdefault(hex(dst), item) == item, "data alias")
            label = "panic location" if "path" in item else "panic text"
            if dst == 0x452990:
                require(bytes.fromhex(item["hex"]) == struct.pack("<QQ", 2, 0), "stage niche")
                label = "stage niche"
        r.update(reference=dst, symbol=label)
    require(place(a, body, fields) == code, "binding")
    require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "missing field")
    crossed = []
    for field in fields:
        if field["reference"] not in (A, STAGE[EST]):
            continue
        wrong = CELL[CALL] if field["reference"] == A else STAGE[CALL]
        alternate = [dict(r, reference=wrong) if r is field else r for r in fields]
        bad = place(a, body, alternate)
        require(bad != code and byte_progress.compare(body, bad, fields)["relocation_qualified"],
                "crossed reference")
        crossed.append(field["offset"])
    row["crossed_offsets"] = crossed
    return row, body


def controls(folder, image, row, body):
    code = image.read(A, len(body), ".text")
    prior = json.loads((CENSUS/"census.json").read_bytes())["records"][1123]
    start = prior["source_offset"]
    old = (CENSUS/"bodies.bin").read_bytes()[start:start+209]
    require(prior["start"] == A and digest(old) == prior["source_body_sha256"], "prior candidate")
    stats = byte_progress.compare(old, code, prior["relocations"])
    require(not stats["relocation_qualified"] and stats["raw_equal_bytes"] == 157, "baseline")
    wide, = functions(folder/"wide", "::<tokio::runtime::task::core::Cell<")
    raw, mask = wide[0].body(*wide[2:])
    require(len(raw) == len(code) and [x[0] for x in mask] ==
            [r["offset"] for r in row["relocations"]], "wide extent or fields")
    diff = byte_progress.compare(raw, code, row["relocations"])
    require(diff["non_relocation_difference_offsets"] == [44, 56, 66, 84, 138, 156, 183], "wider job")
    three, = functions(folder/"three", "::<tokio::runtime::task::core::Cell<")
    abort, = functions(folder/"three", "::raw::drop_abort_handle::<")
    short = abort[0].body(*abort[2:])[0]
    require(three[0].body(*three[2:])[0] == body and len(short) == 58, "CGU sensitivity")
    extents = {}
    for mode in ("base", "cost"):
        lengths = {}
        for va, pattern in [(A, "::<tokio::runtime::task::core::Cell<"),
                            (ST, "::<tokio::runtime::task::core::Stage<"),
                            (READ, "::raw::try_read_output::<"), (SHUTDOWN, "::raw::shutdown::<")]:
            f, = functions(folder/mode, pattern)
            raw_variant = f[0].body(*f[2:])[0]
            lengths[hex(va)] = dict(size=len(raw_variant), sha256=digest(raw_variant))
            if mode == "base" and va == A:
                require(raw_variant == body, "smaller result")
        expected = [209, 281, 423, 200] if mode == "base" else [256, 54, 344, 317]
        require([x["size"] for x in lengths.values()] == expected, "inline controls")
        extents[mode] = lengths
    return dict(extents=extents, prior=stats, wide=diff, wide_sha256=digest(raw), three_abort_bytes=len(short),
                three_abort_sha256=digest(short))


def compare(folder, image, target):
    o = module(folder/"inline")
    objects = [unwind.Object(p.read_bytes()) for p in (folder/"inline").glob("probe.tokio-*.o")]
    funcs, table = callbacks(o, image)
    funcs[A], = functions(folder/"inline", "::<tokio::runtime::task::core::Cell<")
    funcs[ST], = functions(folder/"inline", "::<tokio::runtime::task::core::Stage<")
    constants, helpers, rows, blob = {}, {}, [], bytearray()
    for a in EXPECTED:
        row, body = check_row(funcs[a], a, image, target, objects, constants, helpers, funcs[A])
        row["source_offset"] = len(blob)
        blob.extend(body)
        rows.append(row)
    require([r["crossed_offsets"] for r in rows] == [[37, 120], [8], [43], [115], [469], []], "cross controls")
    require(helpers[hex(ST)]["object_sha256"] == rows[-1]["source_body_sha256"], "stage binding")
    model = json.loads((MODEL/"records.json").read_bytes())["records"][3]
    require(model["source_offset"] == 216 and (MODEL/"tasks.bin").read_bytes()[216:425] == blob[:209],
            "independent model")
    twin, previous = json.loads(DOC.read_bytes())["witnesses"][2:4]
    for prior in (model, previous):
        for key in ("start", "end", "target_body_sha256", "source_body_sha256", "fde", "cie", "lsda"):
            require(prior[key] == rows[0][key], key)
        for x, y in zip(prior["relocations"], rows[0]["relocations"], strict=True):
            require(all(x[k] == y[k] for k in ("offset", "reference", "kind", "addend")), "cross probe")
    require(twin["source_body_sha256"] == rows[0]["source_body_sha256"] and
            place(A, blob[:209], twin["relocations"]) != image.read(A, 209, ".text"), "twin")
    checks = controls(folder, image, rows[0], bytes(blob[:209]))
    return dict(target_sha256=readers.SHA, records=rows, table=table, constants=constants,
                helpers=helpers, checks=checks, resume=check_plt(image),
                callers={hex(a): direct(image, a, A, 1) for a in (EST, DEALLOC, ABORT, SHUTDOWN)}), bytes(blob)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), "two builds")
    image, target = readers.Image(), unwind.load_target()
    proof, data = compare(args.builds[0], image, target)
    require((proof, data) == compare(args.builds[1], image, target), "build drift")
    for filename, raw in (("records.json", (json.dumps(proof, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", data)):
        path = HERE/filename
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, "packet drift")
    print("RE-002 #11387 node #115", readers.SHA)
    print("Two builds agree. Unplaced bodies", digest(data))
    print("start end raw fixed length LSDA crossed")
    for r in proof["records"]:
        print(hex(r["start"]), hex(r["end"]), r["raw_equal_bytes"], r["equal_non_relocation_bytes"],
              r["bytes"], len(r["lsda_hex"])//2, r["crossed_offsets"])
    for key in ("prior", "wide"):
        print(key, proof["checks"][key]["non_relocation_difference_offsets"])
    print("3 CGUs same cell, abort", proof["checks"]["three_abort_bytes"])
    for mode, details in proof["checks"]["extents"].items():
        print(mode, [(va, rec["size"]) for va, rec in details.items()])
    for dst, v in proof["helpers"].items():
        print(dst, v["object_size"], v["target_size"], v["symbol"])
