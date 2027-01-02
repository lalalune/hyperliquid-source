"""Re-derive every binary fact cited by ledger.tsv from node 115 (static)."""
import collections, csv, hashlib, re, runpy, struct
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CLASSES = {"body", "derive", "decoder", "derive-unplaced", "action-type", "drop", "generic", "other", "open"}
peer = runpy.run_path(str(ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"))
data = peer["load_target"]()
if not (hashlib.sha256(data).hexdigest() == SHA):
    raise AssertionError()
extents = {r["start"]: r["end"] for r in peer["fde_extents"](data)[1] if r["section"] == ".text"}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def read(va, n):
    return peer["va_bytes"](data, va, n)


def relative_slots():
    off, = struct.unpack_from("<Q", data, 40)
    size, num = struct.unpack_from("<HH", data, 58)
    out = {}
    for i in range(num):
        s = struct.unpack_from("<IIQQQQIIQQ", data, off + i * size)
        if s[1] == 4:
            for at, info, add in struct.iter_unpack("<QQq", data[s[4]:s[4] + s[5]]):
                if info & 0xffffffff == 8:
                    out[at] = add
    return out


SLOT = relative_slots()
_facts = {}


def facts(start):
    """Direct or GOT-slot branch targets, and every rip-relative destination, of one FDE."""
    if start not in _facts:
        calls, refs = set(), set()
        for pc, n, op, arg in CS.disasm_lite(read(start, extents[start] - start), start):
            m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", arg)
            if m:
                va = pc + n + (1 if m[1] == "+" else -1) * int(m[2], 16)
                refs.add(va)
                if op in ("call", "jmp") and va in SLOT:
                    calls.add(SLOT[va])
            elif op in ("call", "jmp") and arg.startswith("0x"):
                calls.add(int(arg, 16))
        _facts[start] = calls, refs
    return _facts[start]


def text_at(va, n):
    try:
        return read(va, n)
    except Exception:
        return b""


def location(va):
    if va not in SLOT or len(text_at(va + 8, 16)) != 16:
        return ""
    n, line, _ = struct.unpack("<QII", text_at(va + 8, 16))
    return "%s:%d" % (text_at(SLOT[va], n).decode("latin1"), line) if 3 < n < 300 else ""


def holds(start, token):
    kind, _, value = token.partition(":")
    calls, refs = facts(start)
    if kind == "calls":
        return int(value, 16) in calls
    if kind == "caller":
        return int(value, 16) in extents and start in facts(int(value, 16))[0]
    if kind == "loc":
        return any(location(v).endswith(value) for v in refs)
    if kind == "loads":
        return any(SLOT.get(v) == int(value, 16) for v in refs)
    if kind == "vtable":
        return int(value, 16) in refs
    if kind == "key":
        return any(text_at(v, len(value)) == value.encode() for v in refs)
    if kind == "derive":
        want = value.encode()
        return any(text_at(p, len(want) + 1)[:len(want)] == want and text_at(p + len(want), 1) not in b"0123456789"
                   for v in refs for p in (v, SLOT.get(v)) if p)
    raise ValueError(token)


def check(row):
    start, end = int(row["start"], 16), int(row["end"], 16)
    if extents.get(start) != end or end - start != int(row["bytes"]) or row["class"] not in CLASSES:
        return False
    tokens = row["evidence"].split(";")
    return tokens[0].startswith("registry:") or all(holds(start, t) for t in tokens)


def shifted(token):
    kind, _, value = token.partition(":")
    if kind in ("caller", "calls", "loads", "vtable"):
        return "%s:%#x" % (kind, int(value, 16) + 1)
    if kind == "loc":
        return token + "0"
    if kind == "derive":
        return token.replace(" with ", " with 1")
    return token + "\x01"


def main():
    rows = list(csv.DictReader((HERE / "ledger.tsv").open(), delimiter="\t"))
    starts = [int(r["start"], 16) for r in rows]
    if not (starts == sorted(set(starts))):
        raise AssertionError()
    bad = [r["start"] for r in rows if not check(r)]
    if not (not bad):
        raise AssertionError(bad)
    total, tokens = collections.defaultdict(lambda: [0, 0, 0, 0]), 0
    for r in rows:
        i = 0 if r["compared"] == "yes" else 2
        total[r["class"]][i] += 1
        total[r["class"]][i + 1] += int(r["bytes"])
        if not (not check(dict(r, end=hex(int(r["end"], 16) + 1)))):
            raise AssertionError()
        if not r["evidence"].startswith("registry:"):
            for t in r["evidence"].split(";"):
                tokens += 1
                if not (not holds(int(r["start"], 16), shifted(t))):
                    raise AssertionError((r["start"], t))
    print("node 115", SHA)
    print("rows", len(rows), "extents equal .eh_frame, cited facts re-derived", tokens)
    for k, v in sorted(total.items()):
        print("%-16s compared %3d %7d B   uncompared %3d %7d B" % (k, *v))
    print("controls: all", len(rows), "extended extents and all", tokens, "altered facts rejected")


if __name__ == "__main__":
    main()
