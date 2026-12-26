"""Check table.tsv against node #115. Offline; the node is parsed, never run."""
import csv
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/unwind_compare_115.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402

LOOPS = {0x23EA310: 0x23EBEA0, 0x58FC770: 0x5901DD0, 0x5900070: 0x5909B30}
CALLERS = {0x23EA310: (0x2C3CB80, 0x2C3CF30), 0x58FC770: (0x5598040, 0x559C760), 0x5900070: (0x559CD60, 0x559D110)}


def need(ok, what):
    if not ok:
        raise SystemExit("FAIL %s" % (what,))


t = uc.load_target()
relative = {}
r = t.secs[".rela.dyn"]
for at, info, add in struct.iter_unpack("<QQq", t.data[r["offset"]:r["offset"] + r["size"]]):
    if info & 0xFFFFFFFF == 8:
        relative[at] = add


def read(address, size):
    for s in t.secs.values():
        if s["address"] and s["address"] <= address and address + size <= s["address"] + s["size"] and s.get("type") != 8:
            return t.data[s["offset"] + address - s["address"]:][:size]
    return None


def line(site):
    """file:line:column of the panic Location that the 7-byte lea at site loads, or None."""
    code = read(site, 7)
    if code is None or code[0] & 0xF8 != 0x48 or code[1] != 0x8D or code[2] & 0xC7 != 5:
        return None
    at = site + 7 + struct.unpack_from("<i", code, 3)[0]
    record = read(at, 24)
    if at not in relative or record is None:
        return None
    size, row, column = struct.unpack_from("<QII", record, 8)
    text = read(relative[at], size) if 0 < size < 300 else None
    return "%s:%d:%d" % (text.decode("ascii", "replace"), row, column) if text else None


def calls(function, callee):
    body = t.body(function, t.fdes[function]["end"] - function)
    return any(body[i] in (0xE8, 0xE9) and function + i + 5 + struct.unpack_from("<i", body, i + 1)[0] == callee for i in range(len(body) - 4))


def main():
    rows = list(csv.DictReader((HERE / "table.tsv").open(), delimiter="\t"))
    need(len(rows) == 54, ("row count", len(rows)))
    need(len({r["address"] for r in rows}) == len(rows), "duplicate address row")
    travelling = (ROOT / "research/work-items/RE-001-node115-ownership-rules/travelling-lines.tsv").read_text()
    sites = refused = 0
    for row in rows:
        a = int(row["address"], 16)
        need(t.fdes[a]["end"] - a == int(row["bytes"]), ("size", row["address"]))
        lines = set(row["first_party_locations"].split())
        seen = set()
        for s in row["load_sites"].split():
            s = int(s, 16)
            got = line(s)
            need(a <= s < t.fdes[a]["end"] and got in lines, ("site", hex(s), got))
            seen.add(got)
            sites += 1
            need(line(s + 1) not in lines, ("moved site accepted", hex(s)))
            refused += 1
        need(seen == lines, ("line without a site", row["address"]))
        for x in lines:
            path, number, _ = x.rsplit(":", 2)
            need(any(path in y and number in y.replace(":", "\t").split("\t") for y in travelling.splitlines()), ("not a travelling line", x))
    decided = {int(r["address"], 16) for r in rows if r["decision"] == "orderbook" and r["rule"].startswith("R4")}
    need(decided == set(LOOPS), ("decided rows", decided))
    for a in decided:
        need(calls(a, LOOPS[a]) and all(calls(c, a) for c in CALLERS[a]), ("call", hex(a)))
        need(not calls(a, LOOPS[a] + 1), ("moved call accepted", hex(a)))
        refused += 1
    need(not any(r["decision"] == "dex-registry" for r in rows), "a row goes to dex-registry")
    print("rows %d, sites %d, orderbook %d, undecided %d; %d changed inputs refused" % (
        len(rows), sites, len(decided), sum(r["decision"] == "undecided" for r in rows), refused))
    print("PASS")


main()
