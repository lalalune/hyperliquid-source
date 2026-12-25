"""Build independent input projections from Rust sections and earlier compiler records."""
from project import (HERE, ITEMS, WAVE, LENGTH, OLD_POLL, OLD_CANCEL, capture, check, field, load,
                     only, raw, sections, sha)

MODES = ("poll", "niche1", "typed1", "buffer1", "2", "1-215")
POINT = ITEMS / "RE-009-i3910-point-task"
SPAWN = ITEMS / "RE-009-i3910-point-spawn"
OUTPUT = ITEMS / "RE-009-i3910-point-output"
OWN = ITEMS / "RE-009-node115-archive-task-ownership"
TASKLINK = ITEMS / "RE-009-i3910-task-link"
VALUE = ITEMS / "RE-009-i3910-value-drops"
CORE = ITEMS / "RE-002-i3929-dep-coverage-wave2"
CONTEXT = ITEMS / "RE-008-node115-block-context-drop"
ALT = ITEMS / "RE-011-alt-evm-decoders"


def probes(parent):
    rows, members, controls = {}, {}, {}
    for mode in MODES:
        objects = list(sections(parent / ("final"+mode), "probe.probe.*rcgu.o"))
        table = [(obj, name, names, j, x, n) for obj, name in objects
                 for names, j, x, n in obj.functions()]
        def select(token, size):
            return capture(*only((r for r in table if r[-1] == size and token in r[2][0]), token))
        log = (HERE / ("final"+mode+".log")).read_text().splitlines()
        check(objects and all(sha(obj.data)+"  "+name in log for obj, name in objects), "unit hash "+mode)
        summaries = []
        for obj, name, names, j, x, n in table:
            symbol = names[0]
            if any(s in symbol for s in ("drop_join_handle_slow", "8complete", "cancel_task", "poll..Poll")):
                summaries.append(dict(unit=name, section=j, symbol=symbol, bytes=n, sha256=sha(obj.section(j))))
        controls[mode] = summaries
        if mode == "niche1":
            fn = rows["cancel"] = select("cancel_task", 547)
            check(len({field(fn, i) for i in (119, 290, 387, 405)}) == 1, "cancellation Stage")
            members["model_stage"] = select(field(fn, 119), 200)
        if mode == "buffer1":
            members["string_cancel"] = select("cancel_task", 547)
        if mode == "poll":
            poll = rows["poll"] = select("poll..Poll", 904)
            for key, k in (("body", 183), ("receipt", 222), ("system", 277), ("tree", 505),
                           ("slice", 539), ("receipts", 783), ("systems", 865), ("map", 880)):
                options = [r for r in table if field(poll, k) in r[2]]
                same = [r for r in options if r[1] == poll["unit"]]
                f = capture(*only(same or options, key))
                members[key] = f
                check(bool(same) == (key in ("body", "receipts", "systems", "map")), "import vs local section "+key)
            for kl in ((183, 771), (222, 813), (539, 550, 617)):
                check(len({field(poll, k) for k in kl}) == 1, "private symbol agreement")
    return dict(functions=rows, members=members, variants=controls)


def listed(row, data, size=None):
    pos = row.get("source_offset", row.get("offset"))
    expected = row.get("source_body_sha256", row.get("body_sha256"))
    n = size if size is not None else row["end"] - row["start"]
    body = data[pos:pos+n]
    check(len(body) == n and sha(body) == expected, "prior compiler input")
    return body


def labels(row):
    return [[x["offset"], x.get("kind", x.get("type")), x["addend"], x.get("symbol", "")]
            for x in row.get("fields", row.get("relocations"))]


def template(row, body):
    return dict(raw=body.hex(), fields=labels(row))


def corpus(tasks, small):
    functions = dict(tasks["functions"], **small["functions"])
    wave = load(WAVE / "census.json")["records"]
    wb = (WAVE / "bodies.bin").read_bytes()
    old = {
        "join": (wave[33], wb),
        "complete": (wave[117], wb),
        "cancel": (load(OLD_CANCEL / "census.json")["records"][0], (OLD_CANCEL / "bodies.bin").read_bytes()),
        "poll": (load(OLD_POLL / "records.json")["models"][0], (OLD_POLL / "bodies.bin").read_bytes())}
    for key, (r, blob) in old.items():
        f = functions[key]
        check(listed(r, blob, LENGTH[key]) == raw(f) and
              [i[:3] for i in labels(r)] == [i[:3] for i in f["fields"]], "compiler corroboration "+key)
    templates = {k: template(wave[idx], listed(wave[idx], wb))
                 for k, idx in (("join_peer", 9), ("join_others", 22), ("complete_peer", 113))}
    point = load(POINT / "census.json")["records"][0]
    templates["point"] = template(point, listed(point, (POINT / "bodies.bin").read_bytes()))
    spawn = load(SPAWN / "records.json")
    for k, r in zip(("factory", "cell"), spawn["records"], strict=True):
        body = bytes.fromhex(r["unplaced"])
        check(sha(body) == r["unplaced_sha256"], "factory and Cell templates")
        templates[k] = template(r, body)
    r = load(OUTPUT / "census.json")["records"][0]
    templates["output"] = template(r, bytes.fromhex(r["unplaced"]))
    r = load(OWN / "records.json")["records"][4]
    templates["stage"] = template(r, listed(r, bytes.fromhex((OWN / "rebuilt.hex").read_text())))
    j = load(TASKLINK / "join-object.json")
    templates["parent"] = dict(raw=j["body"], fields=[[k, typ, a, s] for k, s, typ, a in j["fields"]])
    core = load(CORE / "census.json")["records"]
    data = (CORE / "bodies.bin").read_bytes()
    for k, i in (("abort", 102), ("dealloc", 107), ("shutdown", 121)):
        templates[k] = template(core[i], listed(core[i], data))
    value = load(VALUE / "objects.json")
    for role, n in (("block", "429"), ("owner", "80")):
        r = value[n]
        templates[role] = dict(raw=r["body"], fields=[[k, ty, ad, sym] for k, sym, ty, ad in r["fields"]])
    context = load(CONTEXT / "records.json")["records"][2]
    # This older packet stored the actual ET_REL addend under "meaning".
    # Its outer records used zero only for the historical normalization pass.
    templates["context"] = dict(raw=listed(context, (CONTEXT / "bodies.bin").read_bytes()).hex(),
                                 fields=[[r["offset"], r["type"], r["meaning"]["addend"],
                                          r["meaning"]["symbol"]] for r in context["relocations"]])
    carriers = load(ALT / "census.json")["windows"]
    data = (ALT / "bodies.bin").read_bytes()
    for role, i in (("archive", 177), ("option", 175), ("cache", 174)):
        templates[role] = template(carriers[i], listed(carriers[i], data))
    for role in ("receipt", "system", "tree", "slice", "receipts", "systems", "map"):
        templates[role] = small["members"][role]
    table = [{k: s[k] for k in ("offset", "role", "kind", "addend")} for s in spawn["table"]["slots"]]
    return dict(templates=templates, functions=functions, table=table, descriptors=tasks["descriptors"])
