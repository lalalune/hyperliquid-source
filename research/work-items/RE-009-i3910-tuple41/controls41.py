"""Independent negative builds and single-site damage controls. All changes are in memory."""
from collections import Counter
from contextlib import contextmanager
import copy

from model41 import ENTRIES, body, only, require, same
from replay import verify as checker
import audit41
import dispatch41
import format41
import solve41
import tables41


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return 1
    raise ValueError("accepted invalid control "+fn.__name__)


def bits(raw):
    b = bytearray(raw)
    count = 0
    for i in range(len(raw)):
        b[i] ^= 1
        count += reject(same, b, raw)
        b[i] ^= 1
    return count


@contextmanager
def redirect(v, p, address):
    saved = v.dynamic
    require(saved[p] != address, "empty redirect")
    try:
        v.dynamic = {**saved, p: address}
        yield
    finally:
        v.dynamic = saved


def controls(target, v, compiler, extra, prediction, output, frames, records):
    counts = Counter()
    main = compiler["main"]
    row = extra["8"]["compiler"]
    for item, audit in zip(prediction["windows"], records, strict=True):
        a = int(item["start"], 16)
        counts["reads"] += reject(v.read, a, 1)
        counts["overlaps"] += reject(v.read, a-1, 2)
        model = audit41.methods(row, item["role"])
        shifted = solve41.link(a, model, int(item["destination"], 16)+1)
        counts["shift"] += reject(same, shifted, target.elf.body(a, ENTRIES[a]))
        for key, value in (("addend", 0), ("kind", 1), ("offset", model["field"]["offset"]+1)):
            bad = copy.deepcopy(model)
            bad["field"][key] = value
            counts[key] += reject(body, bad)
        bad = copy.deepcopy(audit)
        field = bad["fields"][0]
        field["to"] = hex(int(field["to"], 16)+1)
        counts["audit_destination"] += reject(checker.check, target, bad)
    counts["text_bit"] = bits(output)
    counts["unwind_bit"] = sum(bits(raw) for raw in frames.values())

    # Restore identical wrapper bytes from the allocator control. The callee has changed.
    io = compiler["system"]["methods"]["io"]
    same(body(io), body(main["methods"]["io"]))
    same((io["callee"]["size"], v.code(io["callee"])), (623, []))
    counts["system_helper"] += reject(format41.display, v, compiler["system"])
    io_start = only(int(r["start"], 16) for r in prediction["windows"] if r["role"] == "io.display")
    for profile in (compiler["split"], extra["12"]["compiler"]):
        other = profile["methods"]["io"]
        same(body(other), body(io))
        same(len(bytes.fromhex(other["cfa"])), 8)
        counts["io_fde_padding"] += reject(v.frame, io_start, other)
    # One metadata bit changes the identities, leaving the code templates identical.
    for profile in ("quote", "anyway"):
        changed = 0
        for tag, roles in compiler[profile]["ids"].items():
            m = main["groups"][tag]
            for i, (info, value) in enumerate(zip((m["cast"], m["inner"]["type_id"],
                                                  m["outer"]["type_id"]), roles, strict=True)):
                alters = tag == "quote" if profile == "quote" else (i == 2 or (tag == "message" and i == 1))
                same(value != info["literal"], alters)
                if alters:
                    same(v.occurrences(bytes.fromhex(value)), [])
                    changed += reject(v.identity, dict(info, literal=value))
        same(changed, 3 if profile == "quote" else 5)
        counts[profile+"_id"] = changed

    # Valid equal-layout alternatives. The shape comparison alone cannot distinguish swapped ZST tables.
    outer = {r["role"]: int(r["destination"], 16) for r in prediction["windows"] if r["role"].endswith(".boxed")}
    methods = [outer["format.boxed"], outer["integer.boxed"]]
    for x, y in (methods, methods[::-1]):
        with redirect(v, x+56, v.dynamic[y+56]):
            counts["other_outer_type"] += reject(tables41.tables, v, prediction, row, "8", extra["8"])
            counts["other_outer_selection"] += reject(dispatch41.predict, v, row)
    for slot in prediction["arguments"]["display"].values():
        cell = int(slot["slot"], 16)
        with redirect(v, cell, v.dynamic[cell]+1):
            counts["changed_got"] += reject(format41.display, v, row)
    debug = prediction["arguments"]["debug"]
    peers = [(int(a, 16), int(p, 16)) for a, p in debug["peers"]]
    all_words = v.occurrences(b"Error")
    for start, item in debug["brackets"].items():
        a = int(start, 16)
        table = int(item["incoming"][0]["table"], 16)
        with redirect(v, table+24, v.dynamic[table+24]+1):
            counts["changed_debug"] += reject(format41.panic_tables, v, prediction["routes"])
        excluded = {int(addr, 16): info for addr, info in item["excluded"].items()}
        p, _ = format41.bracket(peers, a, all_words, excluded)
        for addr in excluded:
            broken = excluded.copy()
            del broken[addr]
            counts["unexplained_suffix"] += reject(format41.bracket, peers, a, all_words, broken)
            # A wrong suffix really does have the identical five bytes.
            same(v.read(addr, 5), v.read(p, 5))
            bad = solve41.link(a, row["groups"]["format"]["inner"]["debug"], addr)
            counts["wrong_error_copy"] += reject(same, bad, target.elf.body(a, ENTRIES[a]))
    same(solve41.predict(v, row, "extra.json"), (prediction, output), "restored projection")
    return dict(sorted(counts.items()))
