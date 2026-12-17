"""Node #115 Tokio readiness, scheduling and blocking pool relocation checks."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/"RE-002-node115-tokio-builder-link"
PREV_SHA = "7dd28ce599f74b6fb490a9e545a42139f555c53ff3d72ffc2398327317cca689"
CENSUS = "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81"
if sha256((PREV/"rebuild.py").read_bytes()).hexdigest() != \
        "bb3d347d1768d7af4cb830a3b031121eba6607ca541ff3f833bf0e76c3dd4204":
    raise ValueError("previous proof")
prior = SimpleNamespace(**runpy.run_path(str(PREV/"rebuild.py")))
base, db, digest, require, tk = prior.base, prior.db, prior.digest, prior.require, prior.tk


def load(args, tmp):
    e = prior.load(args, tmp)
    prior.place(e)
    prior.data(e, args)
    prior.tls(e, tmp)
    prior.assertions(e)
    prev = json.loads(db.checked(PREV/"linked-comparison.json", PREV_SHA))
    for key in ("assertion_tables", "builder_tls", "builder_helpers", "wheel_trials"):
        # Round-trip tuples used by the assembler to match serialized lists.
        require(json.loads(json.dumps(e.report[key])) == prev[key], "earlier "+key)
    e.prev_ids.update({r["start"]: r for r in prev["records"]})
    e.report.update(builder_sha256=PREV_SHA, readiness_data=[], readiness_witnesses=[],
                    readiness_predictions=[], readiness_census=CENSUS)
    e.placed["tokio-03", 48] = e.placed[tk(12), 52]
    e.jobs = [(tk(n), i, e.placed[tk(n), i]) for n, i in
              ((3, 28), (5, 28), (8, 111), (13, 41), (13, 44), (14, 121), (14, 124), (14, 187), (15, 159))]
    e.jobs.append(("tokio-03", 48, e.placed["tokio-03", 48]))
    e.measured = {v for _, _, v in e.jobs}
    require(len(e.measured) == len(e.jobs) and e.measured.isdisjoint(e.prev_ids), "distinct jobs")
    return e


def data(e):
    # Match split SHF_MERGE 8-byte entries separately.
    for n, i, off, before in ((8, 110, 0, b"deadlock"), (5, 89, 8, b"HTTP/0.9")):
        word = e.objects[tk(n)].data(i)[off:off+8]
        opts = [e.rb+x.start() for x in re.finditer(re.escape(word), e.ro)
                if (e.rb+x.start()) % 8 == 0 and e.rb+x.start() < e.data[prior.driver.U, 127]]
        addr, = [a for a in opts if e.ro[a-e.rb-len(before):a-e.rb] == before]
        e.alts[addr] = [x for x in opts if x != addr]
        e.more[tk(n), i, off] = addr
        e.report["readiness_data"].append([tk(n), i, off, before.decode(), word.hex(), addr, opts])
    zero = e.data[tk(12), 92]
    require(e.ro[zero-e.rb:zero-e.rb+8] == e.objects[tk(5)].data(89)[:8] == bytes(8), "merged zero")
    e.more[tk(5), 89, 0] = zero
    obj = e.objects[tk(14)]
    addr = base.literal(e, obj.data(213)+obj.data(218))+len(obj.data(213))
    e.data[tk(14), 218] = addr
    e.report["readiness_data"].append([tk(14), 218, addr, digest(obj.data(218))])
    # Validate each source coordinate against the locked crate and vendor path.
    u = tk(8)
    o = e.objects[u]
    for i, ref, delta in ((163, 157, 3), (187, 191, -2), (189, 191, -1), (193, 191, 1)):
        (p, k, (_, _, j, v), a), = o.relocations(i)
        size, line, col = struct.unpack_from("<QII", o.data(i), 8)
        src = o.data(j)[v+a:v+a+size].split(b"/tokio-1.53.1/")[1]
        require((p, k) == (0, 1) and len(e.files[src.decode()][line-1]) >= col, "coordinate")
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/"+src
        ptr = base.literal(e, path)
        buf = struct.pack("<QQII", 0, len(path), line, col)
        opts = sorted(x for x, v in e.relative.items() if v == ptr and
                      e.tables[x-e.tb:x-e.tb+24] == buf)
        pos = base.address(e, u, "", ref, 0, 2)+24*delta
        require(pos in opts, "coordinate adjacency")
        e.data[u, i] = pos
        e.alts[pos] = [x for x in opts if x != pos]
        e.report["readiness_data"].append([u, i, path.decode(), line, col, ref, delta, pos, opts])
    # Two drop shims share a body. Compare the symbol name to the earlier
    # worker proof and verify the raw input and target before selecting it.
    name = base.url.symbol(o.names[43].removeprefix(".text."))
    candidates = prior.fixed(e, u, 43, 0, base.STOP)
    match, = [row for row in e.worker["records"] if row["start"] in candidates and
              any(b["symbol"] == name for b in row["builds"])]
    dest = match["start"]
    require(dest not in e.measured and digest(base.expected(e, dest)) == match["sha256"] and
            digest(o.data(43)) == match["unlinked_sha256"], "worker drop")
    e.placed[u, 43] = dest
    e.alts[dest] = [v for v in candidates if v != dest]
    e.report["readiness_witnesses"].append([u, 43, name, dest, candidates])

def blocking(e):
    # Resolve the first probe's drop targets through the corresponding
    # relocations of the second probe. The additional two instruction bytes
    # in the second compilation are excluded from the measured image.
    u, i, t, j = "tokio-03", 48, tk(12), 52
    older, other = e.objects[u], e.objects[t]
    for old, new in zip(older.relocations(i), other.relocations(j), strict=True):
        p, k, (s, _, n, v), a = old
        q, kind, (sym, _, m, value), add = new
        require(k == kind and a == add and q-p in (1, 2), "blocking pool relocation")
        if k == 22:
            key = e.definitions[s]
            require(s == sym and "RandomState" in s and
                    e.more[key] == e.report["random_state"]["keys"]-e.report["tls"]["size"], "hash state")
        if k == 2:
            require(older.data(n) == other.data(m) and
                    older.data(91) == other.data(89) and (n, m) == (92, 90), "table match")
            e.data[u, n] = e.data[t, m]
        if "drop_slow" in s:
            require(k == 9 and "drop_slow" in sym, "Arc drop")
            root, index, _ = e.definitions[sym]
            target = e.placed[root, index]
            slot, = e.slots[target]
            e.special[s] = slot
            e.report["readiness_witnesses"].append([u, i, p, t, j, q, root, index, target, slot])
        if k == 4 and n:
            require(base.url.symbol(older.names[n]) == base.url.symbol(other.names[m]) and not v and not value,
                    "drop name")
            target = e.placed[t, m]
            opts = prior.fixed(e, u, n, 0, base.STOP)
            require(target in opts, "drop placement")
            e.placed[u, n] = target
            e.alts[target] = [v for v in opts if v != target]
            e.report["readiness_witnesses"].append([u, n, t, m, target, opts])

def bindings(e):
    census = json.loads(db.checked(HERE.parent/"RE-002-node115-rust-vendor-wave6-census/census.json", CENSUS))
    def external(group, idx, marker, opcode=b"\xff\x15"):
        row = census["records"][idx]
        va = row["start"]
        body = base.expected(e, va)
        require(marker in row["symbol"] and va not in e.measured and row["end"] == va+len(body)
                and digest(body) == e.old[va]["target_body_sha256"] == row["target_body_sha256"], "external")
        wins = []
        for field in row["relocations"]:
            if field["kind"] != 9:
                continue
            p, a = field["offset"], field["addend"]
            addr = va+p-a+struct.unpack_from("<i", body, p)[0]
            if addr in group:
                require(field["width"] == 4 and a == -4 and body[p-len(opcode):p] == opcode, "GOT operand")
                wins.append([p, addr])
        (p, slot), = wins
        e.report["readiness_witnesses"].append([CENSUS, idx, va, digest(body), p, slot])
        return slot

    def symbols(u, i, slots):
        found = []
        for p, k, (s, _, _, _), a in e.objects[u].relocations(i):
            if k == 9 and ("grow_one" in s or "assert_failed" in s):
                t, j, _ = e.definitions[s]
                if "assert_failed" in s and t != tk(7):
                    continue
                if "grow_one" in s and e.placed[t, j] not in {e.relative[x] for x in slots}:
                    continue
                require(a == -4, "GOT addend")
                found.append((p, s))
        return found

    def sibling(va, obj, section, p, slot_set):
        require(va not in e.measured and va in prior.fixed(e, obj, section, 0, base.STOP), "separate caller")
        body = base.expected(e, va)
        addr = va+p+4+struct.unpack_from("<i", body, p)[0]
        require(digest(body) == e.old[va]["target_body_sha256"] and addr in slot_set and
                (body[p-2:p] == b"\xff\x15" or body[p-3:p] == b"\x4c\x8b\x2d"), "caller slot")
        e.report["readiness_witnesses"].append([obj, section, va, digest(body), p, addr])
        return addr

    def infer(remaining, sites, slots, occupied):
        # Each recipient has a distinct compiler symbol, with just one
        # relocation naming that symbol. Bind a recipient only by exhausting
        # the slots used by every OTHER caller. Verify all negatives later.
        callers = {}
        for n, i in sites:
            u = tk(n)
            (p, s), = symbols(u, i, slots)
            va = e.placed[u, i]
            require(va in e.measured and s not in callers, "distinct callers")
            callers[s] = (u, i, va, p)
        require(len(callers) == len(remaining) and set(remaining) == slots-occupied, "slot count")
        for sym, (u, i, va, p) in callers.items():
            used = set()
            observations = []
            for other, (t, j, peer, q) in callers.items():
                if sym == other:
                    continue
                require(peer != va, "held out")
                code = base.expected(e, peer)
                ref = peer+q+4+struct.unpack_from("<i", code, q)[0]
                require(ref in remaining and code[q-2:q] == b"\xff\x15" and
                        digest(code) == e.old[peer]["target_body_sha256"], "peer slot")
                used.add(ref)
                observations.append([t, j, peer, q, digest(code), ref])
            dest, = remaining-used
            e.special[sym] = dest
            e.alts[dest] = sorted(slots-{dest})
            e.report["readiness_predictions"].append([u, i, va, p, sorted(slots), sorted(occupied),
                                                      observations, dest])

    # The 24- and 26-index sections in this build each have several
    # Rust monomorphization symbols coalesced to one function body.
    for i, count in ((24, 3), (26, 5)):
        helper = tk(6), i
        slots = set(e.slots[e.placed[helper]])
        names = {s for s, key in e.definitions.items() if key == (*helper, 0) and "grow_one" in s}
        require(len(names) == len(slots) == count, "RawVec aliases")
        u = tk(8)
        anchor = e.placed[u, 104]
        bound = {s: sibling(anchor, u, 104, p, slots) for p, s in symbols(u, 104, slots)}
        if i == 24:
            infer(slots-set(bound.values()), ((3, 28), (14, 187)), slots, set(bound.values()))
        else:
            for n, j in ((3, 26), (4, 101)):
                (p, s), = symbols(tk(n), j, slots)
                got = sibling(e.placed[tk(n), j], tk(n), j, p, slots)
                require(s not in bound or bound[s] == got, "repeated alias")
                bound[s] = got
            # deregister_source and RegistrationSet::shutdown grow the same
            # registration vector. The former is outside this packet.
            (p, s), = symbols(tk(14), 124, slots)
            got = bound[s] = external(slots, 10, "deregister_source")
            e.special[s] = got
            e.alts[got] = sorted(slots-{got})
            infer(slots-set(bound.values()), ((8, 111),), slots, set(bound.values()))
        require(len(bound) == len(set(bound.values())) and set(bound) <= names, "alias coverage")
    # Assertion tables were reconstructed from the previous probe. One slot
    # names the non-Option Debug adapter, one is used by both timer wheels,
    # and one by the independent batch semaphore Acquire::poll.
    tables = e.report["assertion_tables"]
    slots = {a for va, *_ in tables for a in e.slots[va]}
    require(len(slots) == 6 and len({x[1] for x in tables}) == 6, "assertion slots")
    wheel, = {slot for _, slot in e.cross.values()}
    other, = e.slots[tables[-1][0]]
    occupied = {wheel, other, external(slots, 205, "batch_semaphore..Acquire")}
    infer(slots-occupied, ((5, 28), (14, 121), (15, 159)), slots, occupied)

    # The log4rs rolling-file body uses the other slot for the same
    # coalesced formatter. Treat the two distinct uses as different aliases
    # and retain the opposite prediction as a full negative image hash.
    u = tk(13)
    sym, = [s for _, k, (s, _, _, _), _ in e.objects[u].relocations(41) if "OsString" in s and k == 9]
    t, j, _ = e.definitions[sym]
    method, = prior.fixed(e, t, j, 0, base.STOP)
    slots = set(e.slots[method])
    used = external(slots, 148, "FixedWindowRoller", b"\x48\x8b\x05")
    dest, = slots-{used}
    e.special[sym] = dest
    e.alts[dest] = [used]
    e.report["readiness_witnesses"].append([u, 41, t, j, sym, method, dest, used])
    # Only one complete unmasked ParseIntError formatter in the frozen
    # ledger has a matching name and a live GOT slot.
    sym, = [s for _, k, (s, _, _, _), _ in e.objects[u].relocations(44) if "ParseIntError" in s and k == 9]
    options = [v for v, row in e.old.items() if sym in row["label"] and e.slots.get(v)]
    target, = [v for v in options if e.old[v]["source"]["body_sha256"] ==
               e.old[v]["target_body_sha256"] == digest(base.expected(e, v))]
    dest, = e.slots[target]
    e.special[sym] = dest
    e.alts[dest] = [s for v in options for s in e.slots[v] if s != dest]
    require(e.alts[dest], "alternative formatter")
    e.report["readiness_witnesses"].append([u, 44, sym, target, dest, options])

def rebuild(args, tmp):
    e = load(args, tmp)
    data(e)
    blocking(e)
    bindings(e)
    records, image = [], bytearray()
    for u, i, va in sorted(e.jobs, key=lambda x: x[2]):
        build, code = prior.link(e, u, i)
        raw = e.objects[u].data(i)
        end = e.frames[va]["end"]
        require(end == va+len(code), "full FDE")
        name = build["symbol"].removeprefix("unlikely.")
        dep = next((kind for prefix, kind in (("_ZN4core", "rust-core"), ("_ZN5alloc", "rust-alloc"),
                                              ("_ZN3std", "rust-std")) if name.startswith(prefix)),
                   "vendored-crates")
        record = dict(start=va, end=end, length=len(code), fde=e.frames[va]["fde"], component="foundation",
                      dependency=dep, builds=[build], unlinked_sha256=digest(raw), sha256=digest(code),
                      offset=len(image), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            row, = old
            require((va, end, digest(code)) == (row["start"], row["end"], row["target_body_sha256"]) and
                    row["source"]["body_sha256"] == digest(raw), "earlier compiler bytes "+hex(va))
            record.update(id=row["id"], status="upgrade", prior_sha256=digest(raw),
                          component=row["component"], dependency=row["dependency"])
        else:
            record.update(id=f"node115-tokio-readiness-{va:x}", status="new")
        records.append(record)
        image.extend(code)
    runs, text = [], bytearray()
    for span in ((0x5cf5db0, 0x5cf6120), (0x5cf90a0, 0x5cf93f0)):
        first, stop = span
        methods = [r for r in records if first <= r["start"] < stop]
        require([r["start"] for r in methods] == sorted(v for v in e.frames if first <= v < stop),
                "complete run")
        linked = base.codec.uw.z.align_text(tmp, methods, image, first)
        require(linked == e.text[first-e.base:stop-e.base], "full run "+hex(first))
        runs.append(dict(first=first, stop=stop, offset=len(text), methods=len(methods), bytes=len(linked),
                         padding=len(linked)-sum(r["length"] for r in methods), sha256=digest(linked)))
        text.extend(linked)
    e.report.update(records=records, helpers=e.helpers, runs=runs, code_bytes=len(image),
                    code_sha256=digest(image), text_sha256=digest(text))
    return {"linked-code.bin": image, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot", "signal", "early", "current", "socket", "mio"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(content)
        else:
            require((HERE/name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
