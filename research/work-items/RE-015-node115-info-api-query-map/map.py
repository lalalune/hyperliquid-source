#!/usr/bin/env python3
"""Static map from each InfoRequest arm to the future chain that answers it in node #115.

arm (dispatcher-map.json) -> boxed outer poll -> boxed inner poll -> locked wrapper -> timed closure -> abci-state reader.
Reads only the pinned binary and the dispatcher map. Runs no node code. No byte credit.

  map.py --extract     re-derive query-map.json from the binary and write it
  map.py --check       re-derive and require equality with the committed query-map.json, except that a function
                       recorded without a window may have gained one since
  map.py --self-test   --check, then require that every corrupted copy of the record is rejected
"""
import argparse
import bisect
import copy
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools")]
import capstone  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPATCHER = ROOT / "research/work-items/RE-015-node115-info-api-dispatcher-map/dispatcher-map.json"
RECORD = HERE / "query-map.json"
REQUEST_RS = ROOT / "src/info-api/src/request.rs"
# Generic callees of every locked wrapper: thread clock, lock ordering helper, panic helper, future destructor.
GENERIC = {0x5C842E0, 0x5C84210, 0x2343B10, 0x29E1C90, 0x26E2610}
STATE_OFFSET = "0xb00]"


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if hashlib.sha256(self.data).hexdigest() != SHA:
            raise SystemExit("target digest mismatch")
        self.sections = sections(self.data)
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        self.slots = {slot: addend for slot, _, addend in struct.iter_unpack(
            "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]])}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cache = {}

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        offset = row["offset"] + va - row["address"]
        return self.data[offset:offset + size]

    def vtable(self, va):
        return [self.slots.get(va + 8 * i, struct.unpack("<Q", self.read(va + 8 * i, 8))[0]) for i in range(4)]

    def lines(self, start):
        if start not in self.cache:
            end = self.fdes[start]
            self.cache[start] = [(i.address, i.mnemonic, i.op_str)
                                 for i in self.md.disasm(self.read(start, end - start), start)]
        return self.cache[start]

    def size(self, start):
        return self.fdes[start] - start

    def direct_calls(self, start):
        return [int(op, 16) for _, m, op in self.lines(start)
                if m in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", op) and int(op, 16) in self.fdes]

    def boxed_vtables(self, start):
        """Vtables (drop, size, align, poll) whose address is taken by an lea in this body."""
        out = []
        for address, m, op in self.lines(start):
            hit = re.fullmatch(r"\w+, \[rip ([+-]) (0x[0-9a-f]+)\]", op) if m == "lea" else None
            if not hit:
                continue
            target = address + self.insn_len(start, address) + (1 if hit[1] == "+" else -1) * int(hit[2], 16)
            try:
                v = self.vtable(target)
            except StopIteration:
                continue
            if 8 <= v[1] < 0x400 and v[0] in self.fdes and v[3] in self.fdes:
                out.append((target, v))
        return out

    def insn_len(self, start, address):
        rows = self.lines(start)
        i = next(k for k, r in enumerate(rows) if r[0] == address)
        return (rows[i + 1][0] if i + 1 < len(rows) else self.fdes[start]) - address

    def state_reader(self, start):
        """Direct call within eight instructions after a load from the state pointer at +0xb00."""
        rows, found = self.lines(start), []
        for i, (_, _, op) in enumerate(rows):
            if STATE_OFFSET in op:
                for _, m, o in rows[i:i + 8]:
                    if m == "call" and re.fullmatch(r"0x[0-9a-f]+", o) and int(o, 16) in self.fdes:
                        found.append(int(o, 16))
                        break
        return sorted(set(found))


def request_names():
    text = REQUEST_RS.read_text().split("as_wire_name")[1].split("discriminant")[0]
    return [n for _, n in re.findall(r"Self::(\w+) => \"(\w+)\",", text)]


def owners():
    sys.path.insert(0, str(ROOT / "tools"))
    from byte_progress import load_registry
    ws = sorted((w["start"], w["end"], w["component"], w["id"]) for w in load_registry(ROOT)["windows"]
                if w.get("target") == "node115")
    starts = [w[0] for w in ws]

    def own(address):
        i = bisect.bisect_right(starts, address) - 1
        while i >= 0 and ws[i][0] <= address:
            if address < ws[i][1]:
                return {"component": ws[i][2], "window": ws[i][3]}
            i -= 1
        return None
    return own


def derive(node, own):
    arms = json.loads(DISPATCHER.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)["arms"]
    names = request_names()
    rows = []
    for arm in arms:
        row = {"arm": arm["arm"], "name": names[arm["arm"]], "states": arm["states"], "boxed": bool(arm["vtables"])}
        if arm["vtables"]:
            outer = int(arm["vtables"][0]["poll"], 16)
            row["outer_poll"] = hex(outer)
            inner = node.boxed_vtables(outer)
            row["inner"] = []
            for table, v in inner:
                item = {"vtable": hex(table), "poll": hex(v[3]), "poll_size": node.size(v[3]), "wrappers": []}
                for w in dict.fromkeys(c for c in node.direct_calls(v[3])
                                       if c not in GENERIC and node.size(c) > 200):
                    wrapper = {"fde": hex(w), "size": node.size(w), "closures": []}
                    for c in dict.fromkeys(c for c in node.direct_calls(w)
                                           if c not in GENERIC and 300 < node.size(c) < 5000):
                        wrapper["closures"].append({"fde": hex(c), "size": node.size(c),
                                                    "owner": own(c),
                                                    "state_readers": [
                                                        {"fde": hex(q), "size": node.size(q), "owner": own(q)}
                                                        for q in node.state_reader(c)]})
                    item["wrappers"].append(wrapper)
                row["inner"].append(item)
        rows.append(row)
    return {"work_item": HERE.name, "target_sha256": SHA, "generic_callees": sorted(hex(g) for g in GENERIC),
            "dispatcher_map_sha256": hashlib.sha256(DISPATCHER.read_bytes()).hexdigest(), "arms": rows}


def summary(doc):
    boxed = [a for a in doc["arms"] if a["boxed"]]
    chained = [a for a in boxed if any(w["closures"] for i in a["inner"] for w in i["wrappers"])]
    read = [a for a in chained if any(c["state_readers"] for i in a["inner"] for w in i["wrappers"]
                                      for c in w["closures"])]
    return len(doc["arms"]), len(boxed), len(chained), len(read)


# Functions without a window when the record was written. An erased owner changes this count.
UNOWNED = 47


def unowned(doc):
    if isinstance(doc, dict):
        return ("owner" in doc and doc["owner"] is None) + sum(map(unowned, doc.values()))
    return sum(map(unowned, doc)) if isinstance(doc, list) else 0


def as_recorded(live, saved):
    """live, keeping a recorded null owner: a function without a window may gain one after the record was written.

    Every other difference stays, including a recorded owner that changed or lost its window.
    """
    if isinstance(live, dict) and isinstance(saved, dict):
        return {k: None if k == "owner" and k in saved and saved[k] is None else as_recorded(v, saved.get(k))
                for k, v in live.items()}
    if isinstance(live, list) and isinstance(saved, list):
        return [as_recorded(v, saved[i] if i < len(saved) else None) for i, v in enumerate(live)]
    return live


def check(doc, node, own):
    if unowned(doc) != UNOWNED or doc != as_recorded(derive(node, own), doc):
        raise AssertionError("record differs from the binary")
    if len(doc["arms"]) != 55 or [a["arm"] for a in doc["arms"]] != list(range(55)):
        raise AssertionError("arm list")
    return summary(doc)


def reject(doc, node, own, label, change):
    bad = copy.deepcopy(doc)
    change(bad)
    try:
        check(bad, node, own)
    except (AssertionError, KeyError, IndexError, TypeError):
        print(f"rejected: {label}")
        return 1
    raise SystemExit(f"control not rejected: {label}")


def controls(doc, node, own):
    first = next(a for a in doc["arms"] if a["boxed"] and a["inner"] and a["inner"][0]["wrappers"][0]["closures"])
    ix = doc["arms"].index(first)

    def closure(d):
        return d["arms"][ix]["inner"][0]["wrappers"][0]["closures"][0]

    def swap(d):
        d["arms"][1]["name"], d["arms"][2]["name"] = d["arms"][2]["name"], d["arms"][1]["name"]

    def reader(d):
        r = next(c for a in d["arms"] for i in a.get("inner", []) for w in i["wrappers"]
                 for c in w["closures"] if c["state_readers"])
        r["state_readers"][0]["fde"] = hex(int(r["state_readers"][0]["fde"], 16) + 0x10)

    def drop_reader(d):
        r = next(c for a in d["arms"] for i in a.get("inner", []) for w in i["wrappers"]
                 for c in w["closures"] if c["state_readers"])
        r["state_readers"] = []

    def owner(d):
        closure(d)["owner"] = {"component": "not-info-api", "window": "x"}

    def erased_owner(d):
        next(c for a in d["arms"] for i in a.get("inner", []) for w in i["wrappers"]
             for c in w["closures"] if c["owner"])["owner"] = None

    n = 0
    n += reject(doc, node, own, "target digest field", lambda d: d.__setitem__("target_sha256", "0" * 64))
    n += reject(doc, node, own, "dispatcher map digest", lambda d: d.__setitem__("dispatcher_map_sha256", "0" * 64))
    n += reject(doc, node, own, "swapped request names", swap)
    n += reject(doc, node, own, "dropped arm", lambda d: d["arms"].pop())
    n += reject(doc, node, own, "moved wrapper", lambda d: d["arms"][ix]["inner"][0]["wrappers"][0].__setitem__("fde", "0x1000"))
    n += reject(doc, node, own, "changed closure size", lambda d: closure(d).__setitem__("size", closure(d)["size"] + 1))
    n += reject(doc, node, own, "moved state reader", reader)
    n += reject(doc, node, own, "dropped state reader", drop_reader)
    n += reject(doc, node, own, "changed registry owner", owner)
    n += reject(doc, node, own, "erased registry owner", erased_owner)
    n += reject(doc, node, own, "unboxed arm marked boxed", lambda d: d["arms"][5].__setitem__("boxed", True))
    print(f"{n} negative controls rejected")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--extract", action="store_true")
    p.add_argument("--check", action="store_true")
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    node, own = Node(), owners()
    if a.extract:
        RECORD.write_text(json.dumps(derive(node, own), indent=1) + "\n")
        print("wrote", RECORD.name)
    doc = json.loads(RECORD.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    arms, boxed, chained, read = check(doc, node, own)
    if a.self_test:
        controls(doc, node, own)
    print(f"PASS: {arms} arms, {boxed} boxed futures, {chained} with a wrapper and timed closure, "
          f"{read} with a state-pointer reader")


if __name__ == "__main__":
    main()
