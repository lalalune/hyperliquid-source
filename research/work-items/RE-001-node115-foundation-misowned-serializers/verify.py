"""Move foundation-registered serializers of types that the owner table gives to another component, after checking each body in #115.

Reads the #115 ELF as data (never runs it). For each row of moves.tsv the check requires
(a) the registered window at that extent, with the stated id;
(b) every listed key of the type to be loaded by a RIP-relative lea in the window body (start of a .rodata string),
    or, for keys the rmp writer stores inline, its first two bytes to be a 16-bit mov immediate;
(c) RE-001-node115-function-owners/type-owners.tsv to give the type to the target component with basis reviewed;
    or, for rows with check=callers, every direct caller to be a registered dependency-tagged serde helper whose
    own callers are all first-party windows of the target component (call/jump edges of RE-001-node115-fde-component-ownership).
Only the component field changes; ids, extents, sources and dependency tags stay.
(default) write review.tsv.  --apply also moves the checked windows and appends them to moved-windows.tsv.
"""
import csv, hashlib, json, struct, sys
from pathlib import Path
import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/type-owners.tsv"
MOVED = ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"


class Node:
    def __init__(self):
        self.b = ELF.read_bytes()
        if hashlib.sha256(self.b).hexdigest() != SHA:
            raise ValueError("target digest")
        so, n = struct.unpack_from("<Q", self.b, 0x28)[0], struct.unpack_from("<H", self.b, 0x3c)[0]
        self.secs = [struct.unpack_from("<IIQQQQIIQQ", self.b, so + i * 64) for i in range(n)]

    def read(self, va, k):
        for s in self.secs:
            if s[3] and s[3] <= va < s[3] + s[5] and s[1] != 8:
                o = va - s[3] + s[4]
                return self.b[o:o + k]
        return b""

    def lea_texts(self, start, size):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        out, imm = [], []
        for ins in md.disasm(self.read(start, size), start):
            if ins.mnemonic == "lea" and "rip" in ins.op_str:
                out.append(self.read(ins.address + ins.size + ins.operands[1].mem.disp, 32))
            elif ins.mnemonic == "mov" and ins.operands[-1].type == capstone.x86.X86_OP_IMM and ins.operands[0].size == 2:
                imm.append((ins.operands[-1].imm & 0xffff).to_bytes(2, "little"))
        return out, imm


def caller_graph():
    import bisect, collections
    sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-fde-component-ownership"))
    import ownership
    image, fdes, rows = ownership.graph(6)
    starts = [s for s, _ in fdes]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    up = collections.defaultdict(set)
    for start, branches, _, _, _ in rows:
        for c in {containing(t) for t in branches} - {None, start}:
            up[c].add(start)
    return up


def caller_chain(up, by_start, start, to):
    """Every direct caller is a registered dependency-tagged helper and every caller of those is registered to the target."""
    notes = []
    first = sorted(up.get(start, ()))
    if not first:
        return False, "no direct caller"
    for c in first:
        w = by_start.get(c)
        if not w or not w.get("dependency"):
            return False, "caller 0x%x is not a registered dependency helper" % c
        second = sorted(up.get(c, ()))
        if not second or any((by_start.get(cc) or {}).get("component") != to or (by_start.get(cc) or {}).get("dependency")
                             for cc in second):
            return False, "callers of 0x%x are not all first-party %s" % (c, to)
        notes.append("0x%x (%s) <- %s" % (c, w.get("dependency"), " ".join("0x%x" % cc for cc in second)))
    return True, "; ".join(notes)


def registry():
    where = {}
    for p in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(p.read_text()).get("windows", []):
            where[w["id"]] = (p, w)
    return where


def move_text(path, wid, old, new):
    text = path.read_text()
    i = text.index('"' + wid + '"')
    a = text.rindex("{", 0, i)
    nxt = text.find('"id"', i + len(wid) + 2)
    nxt = len(text) if nxt < 0 else nxt
    seg = text[a:nxt]
    for key in ('"component":"%s"', '"component": "%s"'):
        if seg.count(key % old) == 1:
            seg = seg.replace(key % old, key % new)
            break
    else:
        raise ValueError("component field of " + wid)
    text = text[:a] + seg + text[nxt:]
    before = json.loads(path.read_text())
    after = json.loads(text)
    for w in before["windows"]:
        if w["id"] == wid:
            w["component"] = new
    if before != after:
        raise ValueError("text edit changed more than one component field: " + wid)
    path.write_text(text)


EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse --short HEAD', 'd5e4fe5a72', '$ python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py   (registry before the move)', '0x2928fd0 1043 Aqav2TokenInfo assets 6/6 move', '0x3c45ec0 1043 Aqav2TokenInfo assets 6/6 move', '0x5a2aa20 1043 Aqav2TokenInfo assets 6/6 move', '0x2928940 968 Aqav2TokenInfo assets 6/6 move', '0x3c462e0 968 Aqav2TokenInfo assets 6/6 move', '0x5a2ae40 968 Aqav2TokenInfo assets 6/6 move', '0x3be6b90 669 EpochValues staking 2/2 move', '7 of 7 windows checked for their owner, 6702 B', '$ python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py --apply', '0x2928fd0 1043 Aqav2TokenInfo assets 6/6 move', '0x3c45ec0 1043 Aqav2TokenInfo assets 6/6 move', '0x5a2aa20 1043 Aqav2TokenInfo assets 6/6 move', '0x2928940 968 Aqav2TokenInfo assets 6/6 move', '0x3c462e0 968 Aqav2TokenInfo assets 6/6 move', '0x5a2ae40 968 Aqav2TokenInfo assets 6/6 move', '0x3be6b90 669 EpochValues staking 2/2 move', '7 of 7 windows checked for their owner, 6702 B', 'moved 7', '$ git diff --stat', ' research/byte-windows/fp-foundation.json                           | 2 +-', ' research/byte-windows/vendored-crates-p16-epoch-values.json        | 2 +-', ' .../work-items/RE-001-node115-function-owners/moved-windows.tsv    | 7 +++++++', ' 3 files changed, 9 insertions(+), 2 deletions(-)', '$ python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py   (after the move; writes the committed review.tsv)', '0x2928fd0 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x3c45ec0 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x5a2aa20 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x2928940 968 Aqav2TokenInfo assets 6/6 at its owner', '0x3c462e0 968 Aqav2TokenInfo assets 6/6 at its owner', '0x5a2ae40 968 Aqav2TokenInfo assets 6/6 at its owner', '0x3be6b90 669 EpochValues staking 2/2 at its owner', '7 of 7 windows checked for their owner, 6702 B', '', '$ git rev-parse --short HEAD   (second round: caller-chain rows for the 4 HashSignatureTracker field writers)', 'f1c4a18f24', '$ python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py   (before the move)', '0x2928fd0 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x3c45ec0 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x5a2aa20 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x2928940 968 Aqav2TokenInfo assets 6/6 at its owner', '0x3c462e0 968 Aqav2TokenInfo assets 6/6 at its owner', '0x5a2ae40 968 Aqav2TokenInfo assets 6/6 at its owner', '0x3be6b90 669 EpochValues staking 2/2 at its owner', '0x275f8b0 573 HardforkHashTracker abci 0/0 move', '0x275faf0 573 HardforkHashTracker abci 0/0 move', '0x4214bd0 573 HardforkHashTracker abci 0/0 move', '0x4214e10 573 HardforkHashTracker abci 0/0 move', '11 of 11 windows checked for their owner, 8994 B', '$ python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py --apply', 'moved 4', '$ python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py   (after the move; writes the committed review.tsv)', '0x2928fd0 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x3c45ec0 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x5a2aa20 1043 Aqav2TokenInfo assets 6/6 at its owner', '0x2928940 968 Aqav2TokenInfo assets 6/6 at its owner', '0x3c462e0 968 Aqav2TokenInfo assets 6/6 at its owner', '0x5a2ae40 968 Aqav2TokenInfo assets 6/6 at its owner', '0x3be6b90 669 EpochValues staking 2/2 at its owner', '0x275f8b0 573 HardforkHashTracker abci 0/0 at its owner', '0x275faf0 573 HardforkHashTracker abci 0/0 at its owner', '0x4214bd0 573 HardforkHashTracker abci 0/0 at its owner', '0x4214e10 573 HardforkHashTracker abci 0/0 at its owner', '11 of 11 windows checked for their owner, 8994 B', '$ cut -f1,12 research/work-items/RE-001-node115-foundation-misowned-serializers/review.tsv', 'start_va\tverdict', '0x2928fd0\tat its owner', '0x3c45ec0\tat its owner', '0x5a2aa20\tat its owner', '0x2928940\tat its owner', '0x3c462e0\tat its owner', '0x5a2ae40\tat its owner', '0x3be6b90\tat its owner', '0x275f8b0\tat its owner', '0x275faf0\tat its owner', '0x4214bd0\tat its owner', '0x4214e10\tat its owner', '$ cut -f1,10 research/work-items/RE-001-node115-foundation-misowned-serializers/review.tsv   (caller chains)', '0x275f8b0\t0x282ccc0 (vendored-crates) <- 0x275ef30', '0x275faf0\t0x282c930 (vendored-crates) <- 0x275f360', '0x4214bd0\t0x43082b0 (vendored-crates) <- 0x42146b0', '0x4214e10\t0x43081e0 (vendored-crates) <- 0x42148b0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = Node()
    owners = {r["type"]: r for r in csv.DictReader(OWNERS.open(), delimiter="\t")}
    where = registry()
    rows, todo = [], []
    by_start = {w["start"]: w for p, w in where.values() if w.get("target") == "node115"}
    up = None
    for m in csv.DictReader((PACKET / "moves.tsv").open(), delimiter="\t"):
        start, size = int(m["start_va"], 16), int(m["size"])
        r = dict(m)
        p, w = where.get(m["window_id"], (None, None))
        keys = [] if m["keys"] == "-" else m["keys"].split()
        chain_ok = True
        if m.get("check") == "callers":
            up = up or caller_graph()
            chain_ok, r["callers"] = caller_chain(up, by_start, start, m["to"])
        texts, imms = node.lea_texts(start, size)
        how = {}
        for k in keys:
            if any(t.startswith(k.encode()) for t in texts):
                how[k] = "lea"
            elif k.encode()[:2] in imms:
                how[k] = "imm16"
        missing = [k for k in keys if k not in how]
        r["found_by"] = " ".join(k + ":" + how[k] for k in keys if k in how)
        own = owners.get(m["type"], {})
        if w is None or w["start"] != start or w["end"] - w["start"] != size:
            r["verdict"] = "not registered at this extent"
        elif not chain_ok:
            r["verdict"] = "kept: " + r["callers"]
        elif missing:
            r["verdict"] = "kept: keys not loaded: " + " ".join(missing)
        elif m.get("check") != "callers" and (own.get("owner") != "component:" + m["to"] or own.get("basis") != "reviewed"):
            r["verdict"] = "kept: owner table gives %s (%s)" % (own.get("owner"), own.get("basis"))
        elif w["component"] == m["to"]:
            r["verdict"] = "at its owner"
        elif w["component"] == "foundation":
            r["verdict"] = "move"
            todo.append((p, w, m["to"]))
        else:
            r["verdict"] = "registered to " + w["component"]
        r["shard"] = str(p.relative_to(ROOT)) if p else ""
        r["keys_loaded"] = str(len(keys) - len(missing)) + "/" + str(len(keys))
        rows.append(r)
        print(m["start_va"], m["size"], m["type"], m["to"], r["keys_loaded"], r["verdict"])
    cols = ["start_va", "size", "window_id", "type", "to", "check", "keys", "keys_loaded", "found_by", "callers", "shard", "verdict"]
    with (PACKET / "review.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        for r in rows:
            wr.writerow({k: r.get(k, "") for k in cols})
    ok = [r for r in rows if r["verdict"] in ("move", "at its owner")]
    print(len(ok), "of", len(rows), "windows checked for their owner,", sum(int(r["size"]) for r in ok), "B")
    if "--apply" in sys.argv:
        table = []
        for p, w, to in todo:
            move_text(p, w["id"], "foundation", to)
            table.append("\t".join([hex(w["start"]), w["id"], "foundation", w.get("dependency", ""), to,
                                    w.get("dependency", ""), ""]) + "\n")
        if table:
            with MOVED.open("a") as fh:
                fh.write("".join(table))
        print("moved", len(table))


if __name__ == "__main__":
    main()
