"""Re-derive every ownership anchor of verdicts.tsv from the node 115 ELF (Capstone 5; read only, never executed)."""
import bisect, glob, hashlib, json, re, struct, sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STATUS = ("evm", "dependency", "other", "open")


class Image:
    """FDE extents, RELATIVE relocations, direct transfers and RIP-relative operands."""

    def __init__(self, path=NODE):
        self.b = b = Path(path).read_bytes()
        if hashlib.sha256(b).hexdigest() != SHA:
            raise ValueError("not node 115")
        shoff = struct.unpack_from("<Q", b, 40)[0]
        num, stridx = struct.unpack_from("<HH", b, 60)
        raw = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(num)]
        names = raw[stridx][4]
        self.sec = dict()
        for s in raw:
            n = b[names + s[0]:b.index(b"\0", names + s[0])].decode()
            self.sec[n] = (s[3], s[4], s[5])
        va, off, size = self.sec[".eh_frame"]
        p, out = off, set()
        while p < off + size:
            ln, cid = struct.unpack_from("<II", b, p)
            if ln and cid:
                pc = struct.unpack_from("<i", b, p + 8)[0] + va + p + 8 - off
                out.add((pc, pc + struct.unpack_from("<I", b, p + 12)[0]))
            p += 4 + ln
        tva, toff, tsz = self.sec[".text"]
        self.fde = sorted(f for f in out if tva <= f[0] < tva + tsz)
        self.starts = [f[0] for f in self.fde]
        va, off, size = self.sec[".rela.dyn"]
        self.rel = dict()
        for i in range(off, off + size, 24):
            a, info, add = struct.unpack_from("<QQq", b, i)
            if info & 0xFFFFFFFF == 8:
                self.rel[a] = add
        self.callers, self.refs, self.readers = defaultdict(set), defaultdict(set), defaultdict(set)
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.skipdata = True
        rx = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
        for s, e in self.fde:
            for a, sz, m, o in md.disasm_lite(b[s - tva + toff:e - tva + toff], s):
                if "rip" in o:
                    k = rx.search(o)
                    if k:
                        t = a + sz + (-1 if k[1] == "-" else 1) * int(k[2], 0)
                        self.refs[s].add(t)
                        self.readers[t].add(s)
                        if m == "lea":
                            self.callers[t].add(s)
                elif (m == "call" or m[0] == "j") and o[:2] == "0x" and not s <= int(o, 16) < e:
                    self.callers[int(o, 16)].add(s)

    def section(self, a):
        for n, (v, o, s) in self.sec.items():
            if v and v <= a < v + s:
                return n, o + a - v
        return None, None

    def read(self, a, n):
        s, o = self.section(a)
        return self.b[o:o + n] if s and "bss" not in s else b""

    def end(self, start):
        i = bisect.bisect_left(self.starts, start)
        return self.fde[i][1] if i < len(self.fde) and self.starts[i] == start else None

    def strings(self, f):
        """.rodata addresses the function names directly."""
        return [t for t in self.refs[f] if self.section(t)[0] == ".rodata"]

    @lru_cache(maxsize=None)
    def pieces(self, f):
        """Exact text of every (pointer, length) record in .data.rel.ro the function names."""
        out = []
        for t in sorted(self.refs[f]):
            if self.section(t)[0] == ".data.rel.ro" and self.section(self.rel.get(t, 0))[0] == ".rodata":
                n = struct.unpack("<Q", self.read(t + 8, 8))[0]
                if 0 < n < 300:
                    out.append(self.read(self.rel[t], n))
        return out

    def check(self, f, anchor):
        kind, _, arg = anchor.partition(":")
        if kind == "str":
            return any(self.read(t, len(arg)) == arg.encode() for t in self.strings(f))
        if kind == "ty":
            return arg.encode() in self.pieces(f)
        if kind == "loc":
            return any(p.endswith(b".rs") and arg.encode() in p for p in self.pieces(f))
        if kind == "caller":
            return int(arg, 16) in self.callers[f]
        if kind == "sole":
            return self.callers[f] == {int(arg, 16)} and f not in self.rel.values()
        if kind == "callee":
            return f in self.callers[int(arg, 16)]
        if kind == "gotcallee":
            return any(self.rel.get(t) == int(arg, 16) for t in self.refs[f] if self.section(t)[0] == ".got")
        if kind == "slot":
            return self.rel.get(int(arg, 16)) == f
        if kind == "got":
            slot, user = (int(x, 16) for x in arg.split("@"))
            return self.rel.get(slot) == f and user in self.readers[slot]
        raise ValueError("unknown anchor " + anchor)


def rows(text=None):
    out = []
    for line in (text or (PACKET / "verdicts.tsv").read_text()).splitlines()[1:]:
        start, end, status, owner, claim, anchors, note = line.split("\t")
        out.append(dict(start=int(start, 16), end=int(end, 16), status=status, owner=owner, claim=claim,
                        anchors=[a for a in anchors.split(" | ") if a], note=note))
    return out


def audit(img, table):
    bad = []
    seen = set()
    for r in table:
        f = r["start"]
        if f in seen:
            bad.append((hex(f), "duplicate"))
        seen.add(f)
        if img.end(f) != r["end"]:
            bad.append((hex(f), "extent is not one FDE"))
        if r["status"] not in STATUS or (r["status"] == "evm") != (r["owner"] == "evm"):
            bad.append((hex(f), "status"))
        if r["claim"] not in ("intrinsic", "inferred", "unknown") or (r["claim"] == "unknown") != (r["status"] == "open"):
            bad.append((hex(f), "claim"))
        if r["status"] != "open" and not r["anchors"]:
            bad.append((hex(f), "no anchor"))
        bad += [(hex(f), a) for a in r["anchors"] if not img.check(f, a)]
    return bad


EVM_TYPES = tuple("struct " + t for t in (
    "HyperEvm with 15 elements",
    "EvmState with 2 elements",
    "Mempool with 2 elements",
    "BuildBlockContext with 3 elements",
    "SystemTxWire with 3 elements",
    "SendToEvmData with 5 elements",
    "L1ToEvmErc20Transfer with 6 elements",
    "L1ToEvmNativeTokenTransfer with 2 elements",
    "EvmArchiveBlock with 5 elements",
    "BlockBodyWire with 3 elements",
    "SealedBlockWire with 2 elements",
    "SealedHeaderWire with 2 elements",
    "TransactionSignedWire with 2 elements",
    "SignedAuthorizationWire with 6 elements",
    "TxLegacyWire with 7 elements",
    "TxEip2930Wire with 8 elements",
    "TxEip1559Wire with 9 elements",
    "TxEip4844Wire with 11 elements",
    "TxEip7702Wire with 10 elements",
    "ReceiptWire with 4 elements",
    "EvmTxLookup with 2 elements",
    "ReadPrecompileInput with 2 elements",
    "variant ReadPrecompileResult::Ok with 2 elements",
))


def census(img):
    """Every function of the node that names an evm type or an l1/src/evm source file."""
    names = set(t.encode() for t in EVM_TYPES)
    return sorted(f for f in img.starts if any(p in names or p.startswith(b"l1/src/evm/") for p in img.pieces(f)))


def uncounted(found, table, windows):
    known = set(r["start"] for r in table) | set(w["start"] for w in windows)
    return [hex(f) for f in found if f not in known]


def summary(table):
    size = Counter()
    count = Counter()
    for r in table:
        k = r["status"] + "/" + r["claim"]
        count[k] += 1
        size[k] += r["end"] - r["start"]
    return dict((k, dict(functions=count[k], bytes=size[k])) for k in sorted(count))


def registered(table):
    """Live registry: which rows have since been compared, and under which component."""
    w = []
    for p in [ROOT / "research/byte-windows.json"] + [Path(p) for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json")))]:
        w += [x for x in json.loads(p.read_text()).get("windows", []) if x.get("target") == "node115"]
    ext = dict((x["start"], x) for x in w)
    hit = [(r, ext[r["start"]]) for r in table if r["start"] in ext]
    return w, hit


def main():
    img, table = Image(), rows()
    bad = audit(img, table)
    print("rows", len(table), "anchors", sum(len(r["anchors"]) for r in table), "failed", len(bad))
    for b in bad:
        print("FAILED", *b)
    for k, v in summary(table).items():
        print("%-22s %4d functions %8d bytes" % (k, v["functions"], v["bytes"]))
    if "--registry" in sys.argv:
        w, hit = registered(table)
        found = census(img)
        missing = uncounted(found, table, w)
        print("census: functions naming an evm type or source file", len(found), "neither listed nor compared", missing)
        bad += missing
        evm = [x for x in w if x["component"] == "evm" and not x.get("dependency")]
        print("registry: first-party evm windows", len(evm), "bytes", sum(x["end"] - x["start"] for x in evm))
        print("registry: rows already compared", len(hit))
        for r, x in hit:
            print("  ", hex(r["start"]), r["owner"], "->", x["component"], x.get("dependency", ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
