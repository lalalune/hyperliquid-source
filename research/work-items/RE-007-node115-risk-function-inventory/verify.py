"""RE-007 #3916: recheck the risk function inventory against node #115. Reads the captured file; never runs it.

1. Every row is a complete .eh_frame FDE, once.
2. confirmed-type / confirmed-location: the instruction at `site` lies on a decoded instruction boundary of the
   function and refers to `ref`; `ref` is the text itself or a RELATIVE slot {ptr, len, ..}; the text is the evidence.
3. confirmed-registered: the registry held that window under component risk without a dependency tag. Windows that
   other work has moved since are listed, not treated as an error.
4. lead-called-only-by-risk: a scan of every .text byte offset for rel32 operands that reach the function, directly
   or through a pointer slot. Every hit on an instruction boundary must be in a confirmed row, and there is one at least.
Negative controls corrupt a row of each kind and must be rejected."""
import bisect, collections, csv, hashlib, json, struct, sys
from pathlib import Path
import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ADL = ((0x446D47D, 0x7D2414, b"Auto-deleveragings triggered"),
       (0x446D592, 0x7D2430, b"Not performing auto-deleveraging because shortfall is acceptable"))
RISK_FILES = ("l1/src/clearinghouse/", "l1/src/spot_clearinghouse/")


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


class Target:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(hashlib.sha256(self.data).hexdigest() == SHA, "wrong target")
        self.secs = [s for s in sections(self.data) if s["address"] and s["name"] != ".bss"]
        self.text = next(s for s in self.secs if s["name"] == ".text")
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}
        self.starts = sorted(self.fdes)
        self.rel, self.slots = {}, collections.defaultdict(list)
        dyn = next(s for s in self.secs if s["name"] == ".rela.dyn")
        for va, info, addend in struct.iter_unpack("<QQq", self.read(dyn["address"], dyn["size"])):
            if info == 8:
                self.rel[va] = addend
                self.slots[addend].append(va)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.seen = {}

    def read(self, va, size):
        for s in self.secs:
            if s["address"] <= va and va + size <= s["address"] + s["size"]:
                pos = s["offset"] + va - s["address"]
                return self.data[pos:pos + size]
        raise ValueError(f"{va:#x} outside the image")

    def instructions(self, start):
        if start not in self.seen:
            code = self.read(start, self.fdes[start] - start)
            self.seen[start] = {a: (a + n, code[a - start:a - start + n])
                                for a, n, _, _ in self.md.disasm_lite(code, start)}
        return self.seen[start]

    def container(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.fdes[self.starts[i]] else None

    def operand(self, start, site, ref):
        ins = self.instructions(start).get(site)
        check(ins, f"{site:#x} is not an instruction of {start:#x}")
        end, raw = ins
        check(any(site + i + 4 <= end and end + struct.unpack_from("<i", raw, i)[0] == ref
                  for i in range(1, len(raw) - 3)), f"{site:#x} does not refer to {ref:#x}")

    def evidence(self, start, kind, site, ref, text_va, text):
        self.operand(start, site, ref)
        if kind == "confirmed-location":
            path, line, col = text.rsplit(":", 2)
            check(path.startswith(RISK_FILES), "not a risk source file")
            length, got_line, got_col = struct.unpack("<QII", self.read(ref + 8, 16))
            check(self.rel.get(ref) == text_va and (length, got_line, got_col) == (len(path), int(line), int(col)), "Location")
            text = path
        else:
            check(ref == text_va or self.rel.get(ref) == text_va, "text pointer")
        check(self.read(text_va, len(text)) == text.encode(), "text")


def reach(target, goals):
    """{goal: containing FDEs} for rel32 operands that reach a goal function or a slot holding its address."""
    want = {}
    for g in goals:
        want[g] = g
        for slot in target.slots[g]:
            want[slot] = g
    keys = np.array(sorted(want), dtype=np.int64)
    base, size = target.text["address"], target.text["size"]
    code = target.read(base, size)
    found = collections.defaultdict(set)
    for shift in range(4):
        disp = np.frombuffer(code, dtype="<i4", offset=shift, count=(size - shift) // 4).astype(np.int64)
        dest = disp + base + shift + 4 + 4 * np.arange(len(disp), dtype=np.int64)
        hit = np.nonzero(keys[np.minimum(np.searchsorted(keys, dest), len(keys) - 1)] == dest)[0]
        for i in hit:
            end = base + shift + 4 * int(i) + 4
            owner = target.container(end - 1)
            if owner is None:
                continue
            if any(e == end and len(raw) >= 5 for e, raw in target.instructions(owner).values()):
                found[want[int(dest[i])]].add(owner)
    return found


def load():
    with (HERE / "inventory.tsv").open() as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def registry():
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    rows = list(index["windows"])
    for shard in index["shards"]:
        rows += json.loads((ROOT / shard).read_text())["windows"]
    return {w["id"]: w for w in rows if w["target"] == "node115"}


def verify(target, rows, windows, callers):
    n = lambda v: int(v, 16)
    confirmed = {n(r["start_va"]) for r in rows if r["status"].startswith("confirmed")}
    check(len({r["start_va"] for r in rows}) == len(rows), "duplicate row")
    moved = []
    for r in rows:
        start, end = n(r["start_va"]), n(r["end_va"])
        check(target.fdes.get(start) == end, f"{start:#x} is not a complete FDE")
        if r["status"] in ("confirmed-type", "confirmed-location"):
            target.evidence(start, r["status"], n(r["site"]), n(r["ref"]), n(r["text_va"]), r["evidence"])
        elif r["status"] == "confirmed-registered":
            w = windows.get(r["evidence"])
            if not (w and (w["start"], w["end"]) == (start, end) and w["component"] == "risk" and not w.get("dependency")):
                moved.append(r["evidence"])
        elif r["status"] == "lead-called-only-by-risk":
            check(callers[start] - {start}, f"{start:#x} has no caller")
            check(callers[start] - {start} <= confirmed, f"{start:#x} has another caller")
    return moved


def summary(rows, windows):
    starts = {w["start"] for w in windows.values()}
    out = collections.defaultdict(lambda: [0, 0, 0, 0])
    for r in rows:
        start, size = int(r["start_va"], 16), int(r["end_va"], 16) - int(r["start_va"], 16)
        row = out[r["status"]]
        row[0] += 1
        row[1] += size
        if start in starts:
            row[2] += 1
            row[3] += size
    return out


def main():
    target, rows, windows = Target(), load(), registry()
    goals = [int(r["start_va"], 16) for r in rows if r["status"] == "lead-called-only-by-risk"]
    callers = reach(target, goals)
    moved = verify(target, rows, windows, callers)
    print(f"target {SHA}\nrows {len(rows)} verified")
    print("registered rows whose window moved since the inventory:", len(moved), *moved)
    print("status functions bytes compared_functions compared_bytes")
    for status, values in sorted(summary(rows, windows).items()):
        print(status, *values)
    for name in ("confirmed", "lead"):
        new = [r for r in rows if r["status"].startswith(name) and r["in_old_inventory"] == "0"]
        size = sum(int(r["end_va"], 16) - int(r["start_va"], 16) for r in new)
        print(name, "rows missing from the 812-function inventory:", len(new), "functions,", size, "bytes")
    for site, va, text in ADL:
        target.operand(0x446C200, site, va)
        check(target.read(va, len(text)) == text, "ADL text")
        print(f"0x446c200 site {site:#x} -> {va:#x} {text.decode()}")
    pick = lambda s: next(i for i, r in enumerate(rows) if r["status"] == s)
    controls = [("shifted end", pick("confirmed-type"), {"end_va": "0x1"}),
                ("other type", pick("confirmed-type"), {"evidence": "struct NotThisType"}),
                ("shifted site", pick("confirmed-type"), {"site": "0x1419301"}),
                ("other line", pick("confirmed-location"), {"evidence": "l1/src/clearinghouse/clearinghouse.rs:1:1"}),
                ("other file", pick("confirmed-location"), {"evidence": "l1/src/books.rs:1:1"}),
                ("instruction only", pick("confirmed-type"), {"ref": "0x430400"})]
    for label, i, change in controls:
        bad = rows[:i] + [dict(rows[i], **change)] + rows[i + 1:]
        try:
            verify(target, bad, windows, callers)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise SystemExit("accepted " + label)
    i = pick("confirmed-registered")
    bad = rows[:i] + [dict(rows[i], evidence="missing")] + rows[i + 1:]
    check("missing" in verify(target, bad, windows, callers), "accepted unknown window")
    print("reported unknown window")
    goal = goals[0]
    owner = next(iter(callers[goal] - {goal}))
    bad = [dict(r, status="no-risk-evidence") if int(r["start_va"], 16) == owner else r for r in rows]
    try:
        verify(target, bad, windows, callers)
    except ValueError as exc:
        print("rejected demoted caller -", exc)
    else:
        raise SystemExit("accepted demoted caller")


if __name__ == "__main__":
    main()
