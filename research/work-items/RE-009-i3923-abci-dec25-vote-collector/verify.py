#!/usr/bin/env python3
"""Check the validator L1 vote collection of node #115 (0x5b94490, 0x5b8b5a0, 0x50ee500) against compiled Rust.

The probe, the helpers and the flags are those of RE-009-i3923-abci-dec24-vote-step/verify.py: --rebuild, --self-test, --write.
Nothing compiled here, and no captured binary, is ever executed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import importlib.util
import json
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / "RE-009-i3923-abci-dec24-vote-step/verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


step = load("vote_step_shared")
base, need, sha, ROOT = step.base, step.need, step.sha, step.ROOT
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec25-vote-collector.json"
RECORDING = ["--features", "recording"]
SHARED = [
    (r"^_rjem_malloc$", 0x6355830, "_rjem_malloc"),
    (r"7raw_vec12handle_error$", 0x141E264, "handle_error"),
    (r"15clone_operation$", 0x510E650, "OutcomeDeployOperation as core::clone::Clone"),
    (r"7outside11votes_ready$", 0x3688520, "bridge vote tracker: search for votes that became ready"),
    (r"16in_place_collect\w+from_iter", 0x3D9BD70, "in_place_collect"),
    (r"3map\w+7IterMut\w+8Iterator4next", 0x4E19E90, "L1Map::IterMut::next"),
    # The closure is matched in this packet.
    (r"3ops8function5impls\w+5FnMut\w+8call_mut", 0x50EE500, None),
    (r"RawVecInner\w+do_reserve_and_handle", 0x5963A10, "do_reserve_and_handle"),
    (r"13drop_in_placeNt\w+21ValidatorL1VoteAction", 0x5B256F0, "node115-wire-high-drop-563cb50"),
    (r"13drop_in_placeINt\w+3Vec\w+21ValidatorL1VoteAction", 0x5B288D0, "drop_in_place for V"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
]
COLLECTOR = r"21spec_from_iter_nested\w+9from_iter"
CLOSURE = r"3ops8function5impls\w+5FnMut\w+8call_mut"
ALLOC = "alloc (rustc 1.95.0) SpecFromIterNested::from_iter: collect the validator L1 votes that became ready, "
# start, size, function, jump tables, cargo features, dependency, label
BODIES = [
    (0x5B94490, 653, COLLECTOR, [], [], "rust-alloc", ALLOC + "for the step 0x54cae80 (0x5b94490)"),
    (0x5B8B5A0, 653, COLLECTOR, [], RECORDING, "rust-alloc", ALLOC + "for the recording step 0x54ca6b0 (0x5b8b5a0)"),
    (0x50EE500, 723, CLOSURE, [(0x91A3F4, 7)], [], None,
     "Validator L1 vote tracker: clone a vote that is neither done nor expired and has a ready round, mark it done (0x50ee500)"),
]
# Call in each matched step that reaches the collector: address of the call, collector.
CALLERS = [(0x54CB1B4, 0x5B94490), (0x54CA9E4, 0x5B8B5A0)]


def part(entry):
    start, size, name, tables, features, _, _ = entry
    module = load("vote_collector_%x" % start)
    module.START, module.SIZE, module.NAME, module.TABLES, module.FEATURES = start, size, name, tables, features
    module.FUNCTIONS = SHARED
    return module


PARTS = [part(entry) for entry in BODIES]


def build(out):
    return [module.build(out / ("%x" % module.START)) for module in PARTS]


def assemble(node, windows, bodies):
    for at, collector in CALLERS:
        call = node.read(at, 5)
        need(call[:1] == b"\xe8" and at + 5 + int.from_bytes(call[1:], "little", signed=True) == collector, "caller")
    raw, records, rows = b"", [], []
    for module, entry, body in zip(PARTS, BODIES, bodies):
        target, relocations, result, links = module.compare(node, windows, body)
        start, size, dependency, label = module.START, module.SIZE, *entry[5:]
        records.append({
            "start": start, "end": start + size, "target_body_sha256": sha(target), "source_offset": len(raw),
            "source_length": size, "source_body_sha256": sha(body["code"]), "arms": body["arms"],
            "relocations": relocations, "object_relocations": body["relocations"], "links": links,
            "lsda": body["lsda"].hex(), **{k: result[k] for k in (
                "raw_equal_bytes", "equal_non_relocation_bytes", "non_relocation_bytes")}})
        rows.append({
            "id": "node115-abci-3923-dec25-vote-collector-%x" % start, "target": "node115", "component": "abci",
            **({"dependency": dependency} if dependency else {}), "label": label,
            "source_kind": "rustc standard library, first-party types" if dependency else "first-party clean-room rebuild",
            "start": start, "end": start + size, "target_body_sha256": sha(target), "evidence": REL + "/records.json",
            "boundary_basis": "Complete ELF FDE and STT_FUNC, exception and jump tables equal, resolved callees",
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": len(raw), "length": size,
                       "body_sha256": sha(body["code"])},
            "relocations": {"path": REL + "/records.json", "pointer": ["records", len(records) - 1, "relocations"]}})
        raw += body["code"]
    return raw, {"target_sha256": base.NODE_SHA, "records": records}, {"schema_version": 1, "windows": rows}


def stored():
    raw = (HERE / "bodies.bin").read_bytes()
    return [{"code": raw[r["source_offset"]:r["source_offset"] + r["source_length"]], "relocations": r["object_relocations"],
             "lsda": bytes.fromhex(r["lsda"]), "arms": r["arms"]}
            for r in json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_218_2334)["records"]]


def controls(node, windows, bodies):
    def rejects(name, reason, index, change=lambda b: None, start=None):
        body = copy.deepcopy(bodies[index])
        change(body)
        try:
            PARTS[index].compare(node, windows, body, start)
        except ValueError as error:
            need(reason in str(error), "%s: wrong reason: %s" % (name, error))
            print("rejected:", name)
            return
        raise ValueError("control accepted: " + name)

    def flip(at, field="code"):
        def change(body):
            data = bytearray(body[field])
            data[at] ^= 1
            body[field] = bytes(data)
        return change

    def rename(old, new):
        def change(body):
            row = next(r for r in body["relocations"] if old in r["symbol"])
            row["symbol"] = row["symbol"].replace(old, new)
        return change

    def swap(body):
        a, b = body["relocations"][:2]
        a["symbol"], b["symbol"] = b["symbol"], a["symbol"]

    def exchange(body):
        body["arms"][0], body["arms"][1] = body["arms"][1], body["arms"][0]

    collector, closure = bodies[0]["code"], bodies[2]["code"]
    rejects("one bit of the row size 0xb0", "bytes differ", 0, flip(collector.index(b"\xb0\x00\x00\x00")))
    rejects("one bit of the None tag", "bytes differ", 0, flip(collector.index(b"\x14\x00\x00\x00\x00\x00\x00\x80")))
    rejects("one bit of the offset of the done flag", "bytes differ", 2, flip(closure.index(b"\x80\x79\x7c\x00") + 2))
    rejects("one relocated bit", "nonzero RELA", 0, flip(bodies[0]["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", 1, flip(8, "lsda"))
    rejects("missing exception table", "exception table presence", 0, lambda b: b.update(lsda=b""))
    rejects("exception table on the closure", "exception table presence", 2, lambda b: b.update(lsda=b"\xff"))
    rejects("two vote kinds exchanged in the jump table", "jump table target", 2, exchange)
    rejects("next exchanged with the closure", "destination", 0, swap)
    rejects("unknown callee", "symbol role", 2, rename("11votes_ready", "9elsewhere"))
    rejects("short body", "object extent", 2, lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", 0, start=0x5B94491)
    rejects("start of the closure for the collector", "FDE extent", 0, start=0x50EE500)


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--rebuild", "--self-test", "--write"):
        parser.add_argument(flag, action="store_true")
    args = parser.parse_args()
    node, windows = base.Node(), base.registry_labels()
    if args.write or args.rebuild:
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two, ThreadPoolExecutor(2) as pool:
            first, second = pool.map(build, (Path(one) / "a", Path(two) / "other-directory"))
        need(first == second, "rebuild differs")
        print("two offline builds with empty CARGO_HOME are identical")
    if args.write:
        raw, doc, shard = assemble(node, windows, first)
        (HERE / "bodies.bin").write_bytes(raw)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        SHARD.write_text(json.dumps(shard, indent=1) + "\n")
    bodies = stored()
    if args.rebuild:
        # Symbol hashes follow the checkout path; code, tables and field layout do not.
        need(all(a[k] == b[k] for a, b in zip(first, bodies) for k in ("code", "lsda", "arms")), "stored body differs from the rebuild")
        assemble(node, windows, first)
    raw, doc, shard = assemble(node, windows, bodies)
    need(raw == (HERE / "bodies.bin").read_bytes() and doc == json.loads((HERE / "records.json").read_text()), "records")
    need(shard == step.compiler_shard(SHARD, HERE.name), "shard")
    for r in doc["records"]:
        print("%#x..%#x %d/%d raw, %d/%d outside %d relocations" % (
            r["start"], r["end"], r["raw_equal_bytes"], r["source_length"], r["equal_non_relocation_bytes"],
            r["non_relocation_bytes"], len(r["relocations"])))
    if args.self_test:
        controls(node, windows, bodies)
    print("ok")


if __name__ == "__main__":
    main()
