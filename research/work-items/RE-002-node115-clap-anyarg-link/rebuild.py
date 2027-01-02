"""Resolve clap AnyArg implementations, trait tables and reference formatters in node 115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
QUICK = HERE.parent/"RE-002-node115-clap-quicksort-link"
SCRIPT = QUICK/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "a7a36feca554019a83665b20215a6f56fadddface7111421323dd8284fa22cda":
    raise ValueError("changed quicksort proof")
quick = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
codec = quick.prior
ray, base, db, digest, require = quick.ray, quick.base, quick.db, quick.digest, quick.require
symbol = codec.prior.fmt.url.symbol
LEDGER = "f86ab3f61248168bd7abe082203d505cec10c8e6837be069a663c634af6b9616"
A, B, C, D, F, G, H, J, K = ["clap-"+x for x in ("00", "02", "03", "05", "07", "09", "12", "14", "15")]
PAIRS = [(H, 113, 119, 0x165ccb0), (D, 107, 109, 0x166f310), (G, 157, 159, 0x16760d0)]
DISPLAY = [(B, 16, 0x1641940), (J, 9, 0x165dd70), (F, 11, 0x165dd90),
           (H, 60, 0x16697a0), (H, 64, 0x16697c0), (K, 6, 0x1676180)]


def load(args):
    e = quick.load(args)
    quick.placement(e)
    quick.constants(e)
    e.old = {r["start"]: r for r in json.loads(db.checked(args.clap_ledger, LEDGER))["windows"]
             if r["target"] == "node115"}
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=LEDGER, source_registry_sha256=ray.LEDGER,
                    base_registry_sha256=base.REGISTRY, lock_sha256=quick.LOCK, clap_sha256=e.report["clap_sha256"],
                    commit=e.report["commit"], alternatives=[], literals=[], tables=[], locations=[], switches=[])
    e.defs, e.helpers, e.alts, e.refs = defaultdict(set), {}, {}, defaultdict(list)
    for u in (A, B, C, D, F, G, H, J, K):
        n = u.split("-")[1]
        path, = sorted(args.clap_dir.glob("w5_*.clap-*-cgu."+n+".rcgu.o.rcgu.o"))
        obj = e.objects[u] = db.Object(path.read_bytes())
        for s, _, j, v in obj.syms:
            if j and j < len(obj.names) and s and obj.names[j].startswith(".text."):
                key = u, j, v
                e.defs[s].add(key)
    return e


def group(e, u, start, sections):
    for i in sections:
        obj = e.objects[u]
        require(start in base.options(e, u, i) and obj.sec[i][8] == 16, "aligned method "+hex(start))
        e.placed[u, i] = start
        start = (e.frames[start]["end"]+15)&-16
    return start


def placement(e):
    # The two code-identical setting implementations have different
    # neighbors. Require the distinct aliases body immediately after
    # OptBuilder and the preceding error conversion before PosBuilder.
    for u, setter, test, va in PAIRS:
        obj = e.objects[u]
        require("3set" in obj.names[setter] and "6is_set" in obj.names[test], "AnyArg methods")
        end = group(e, u, va, [setter, test])
        if u == G:
            require(group(e, G, 0x1675ff0, [154]) == va and end == 0x1676180, "positional neighbors")
        else:
            alias = 123 if u == H else 113
            require("7aliases" in obj.names[alias], "builder role")
            group(e, u, end, [alias])
    # The two Display methods without fields forward through the first
    # trait method. Both source copies work at either location.
    require(group(e, B, 0x1641570, [12, 16]) == 0x1641950 and
            group(e, K, 0x1676180, [6, 9]) == 0x1676240, "reference formatters")
    require(group(e, J, 0x165dd70, [9]) == 0x165dd90 and
            group(e, F, 0x165dd90, [11]) == 0x165ddb0, "two adjacent formatters")
    group(e, J, 0x165ddb0, [23])
    require(group(e, H, 0x1669760, [58, 62, 60, 64, 70, 72]) == 0x16699f0, "Display run before Base drop")
    require(e.objects[F].data(11) == e.objects[G].data(20) and
            e.objects[F].relocations(11) == e.objects[G].relocations(20), "two 26-byte specializations")
    for u, i, va in DISPLAY:
        require(e.placed[u, i] == va and "Display" in e.objects[u].names[i], "display identity")
    group(e, J, 0x1660710, [105, 107])
    group(e, J, 0x1660020, [66])
    ref = e.objects[J].relocations(105)[1][2][0]
    require(e.defs[ref] == {(H, 64, 0)}, "external Display")
    e.definitions[ref], = e.defs[ref]


def table(e, u, i, pos, alternate=False):
    obj = e.objects[u]
    raw = obj.data(i)
    rel = obj.relocations(i)
    require(raw == e.tables[pos-e.tb:pos-e.tb+len(raw)] and
            [p for p, *_ in rel] == sorted(a-pos for a in e.relative if pos <= a < pos+len(raw)),
            "complete table shape")
    refs = []
    for p, k, (s, _, j, v), ad in rel:
        require((k, v, ad) == (1, 0, 0), "table field")
        target = e.relative[pos+p]
        (unit, h, val), = [(u, j, v)] if j else e.defs[s]
        require(val == 0, "section reference")
        other = e.objects[unit]
        if p == 256:
            require(u == H and target == pos-32 and e.data[u, h] == target, "DispOrder table")
        else:
            require(other.names[h].startswith(".text.") and target in e.frames and
                    e.frames[target]["end"]-target == len(other.data(h)) and
                    target in base.options(e, unit, h), "table method "+hex(target))
            if not alternate:
                require(e.placed.setdefault((unit, h), target) == target, "consistent source placement")
            e.refs[target].append([pos, p, unit, h, alternate])
        refs.append([p, unit, h, target])
    if not alternate:
        require(e.data.setdefault((u, i), pos) == pos, "single source table")
    e.report["tables"].append(dict(unit=u, section=i, address=pos, length=len(raw), alternate=alternate,
                                   sha256=digest(raw), references=refs))


def tables(e):
    # Each concrete type has three ordinary tables, and one extended
    # table with as_base at +264 and a preceding DispOrder table.
    for (_, _, _, va), sections in zip(PAIRS, [(237, 107, 190, 181), (239, 111, 188, 185), (241, 109, 192, 177)]):
        addresses = sorted(p-88 for p, dest in e.relative.items() if dest == va and e.relative.get(p-8) == va+32)
        require(len(addresses) == 4, "repeated AnyArg dispatch")
        extended, = [x for x in addresses if e.relative.get(x+256) == x-32]
        short = [x for x in addresses if x != extended]
        # The extended table shares the exact 29 prefix fields of
        # the ordinary unit-12 table immediately after this group.
        same, = [x for x in short if all(e.relative.get(x+p) == e.relative.get(extended+p)
                                         for p in [0, *range(24, 248, 8)])]
        first, second = [x for x in short if x != same]
        a, c, h, ext = sections
        table(e, H, ext-2, extended-32)
        table(e, H, ext, extended)
        table(e, H, h, same)
        table(e, A, a, first)
        table(e, C, c, second)
        # The first two local copies have indistinguishable source
        # shapes. Preserve both assignments rather than erase aliases.
        table(e, A, a, second, True)
        table(e, C, c, first, True)
    position, = [p-88 for p, dest in e.relative.items() if dest == e.placed[J, 105]]
    table(e, B, 124, position)
    for i in (188, 190, 192):
        pos = e.data[H, i]
        e.alts[pos] = [e.data[H, j] for j in (188, 190, 192) if i != j]


def constants(e):
    obj = e.objects[J]
    # App::set is a distinct panic method. Check the descriptor length,
    # location and intervening formatting literal separately.
    for i in (171, 173):
        (p, k, (_, _, j, v), a), = obj.relocations(i)
        size = struct.unpack_from("<Q", obj.data(i), 8)[0]
        addr = base.literal(e, obj.data(j)[v+a:v+a+size])
        ptr, = [x for x, y in e.relative.items() if y == addr and e.tables[x-e.tb:x-e.tb+len(obj.data(i))] == obj.data(i)]
        require((p, k) == (0, 1), "absolute pointer")
        e.data[J, i] = ptr
        e.report["locations"].append([i, ptr, addr, size, digest(obj.data(i))])
    require(e.data[J, 171]+16 == e.data[J, 173], "App descriptor and location")
    marker = e.extra[codec.C, 223, 0]
    require(obj.data(145)[318:320] == e.ro[marker-e.rb:marker-e.rb+2], "format marker")
    e.extra[J, 145, 318] = marker
    e.extra[J, 145, 415] = base.literal(e, obj.data(145)[415:].split(b"\0")[0]+b"\0")
    words = e.objects[H].data(201)
    require(len(words) == 80 and words == e.objects[D].data(175) == e.objects[G].data(195), "twenty setting masks")
    # Three copies. The FlagBuilder copy ends just before the App
    # message. The PosBuilder copy ends at the quicksort literal.
    opts = [e.rb+m.start() for m in re.finditer(re.escape(words), e.ro)]
    flag = base.literal(e, words+obj.data(170))
    positional = e.data[K, 56]-len(words)
    option, = [x for x in opts if x not in (flag, positional)]
    require(len(opts) == 3 and positional in opts and option < positional, "three complete setting tables")
    labels = b"".join(e.objects[D].data(i) for i in (163, 164, 167, 170))
    require(base.literal(e, labels+words)+len(labels) == option, "option table suffix")
    choices = [flag, option, positional]
    for (u, i), pos in zip([(H, 201), (D, 175), (G, 195)], choices):
        e.data[u, i] = pos
        e.alts[pos] = [x for x in choices if x != pos]
    e.report["masks"] = dict(addresses=choices, length=len(words), sha256=digest(words))
    # The FlagBuilder and PosBuilder switches adjoin known arrays.
    # Between the OptBuilder switch and its array lie four strings.
    data = bytearray()
    switches = [flag-80, option-len(labels)-80, option+80]
    for (u, _, method, _), pos in zip(PAIRS, switches):
        obj = e.objects[u]
        (_, _, (_, _, i, _), _), = obj.relocations(method)
        fields = []
        for p, k, (_, _, j, v), ad in obj.relocations(i):
            require((p, k, j, v) == (len(fields)*4, 2, method, 0), "jump field")
            fields.append((p, e.placed[u, method], ad))
        raw = obj.data(i)
        require(len(raw) == 80 and len(fields) == 20, "twenty switch arms")
        linked = db.prior.apply_pc32(raw, pos, fields)
        require(linked == e.ro[pos-e.rb:pos-e.rb+len(raw)], "full jump table")
        controls = []
        for n, (p, target, add) in enumerate(fields):
            moved = fields.copy()
            moved[n] = p, target+1, add
            wrong = db.prior.apply_pc32(raw, pos, moved)
            require(wrong != linked, "shifted entry")
            controls.append(digest(wrong))
        e.data[u, i] = pos
        e.alts[pos] = [x for x in switches if x != pos]
        e.report["switches"].append(dict(unit=u, section=i, address=pos, offset=len(data), fields=fields,
                                         controls=controls, sha256=digest(linked)))
        data.extend(linked)
    return data


def raw_method(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    require(not obj.relocations(i) and raw == base.expected(e, va), "unmodified method "+hex(va))
    wrong = bytes([raw[0]^1])+raw[1:]
    require(wrong != base.expected(e, va), "mutated first byte")
    build = dict(unit=u, section_index=i, symbol=symbol(obj.names[i].removeprefix(".text.")),
                 fields=[], controls=[[0, digest(wrong)]], control_offset=0, control_sha256=digest(wrong),
                 mutation="xor_first_byte")
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(raw), before_raw_equal_bytes=len(raw)), raw


def measure(e):
    data, rows, known, held = bytearray(), [], [], []
    groups = defaultdict(list)
    participants = {x: [ref[2:4] for ref in refs if not ref[-1]] for x, refs in e.refs.items()}
    participants.update({x: [[u, i]] for u, i, x in DISPLAY})
    previous = 0
    for va, names in sorted(participants.items()):
        end = e.frames[va]["end"]
        require(previous <= va, "disjoint methods")
        previous = end
        (unit, i), = set(map(tuple, names))
        obj = e.objects[unit]
        require(e.placed[unit, i] == va and len(obj.data(i)) == end-va, "source placement")
        candidates = sorted({(r[2], r[3]) for r in e.refs.get(va, [])} | {(unit, i)})
        if va == 0x165dd90:
            candidates.append((G, 20))
        if va in (0x1641940, 0x1676180):
            candidates = [(B, 16), (K, 6)]
        alts = []
        for u, sec in candidates:
            o = e.objects[u]
            require(o.data(sec) == obj.data(i), "source alias")
            alts.append([u, sec, o.names[sec]])
        hits = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if hits:
            r, = hits
            require(r["start"] == va and r["end"] == end and
                    r["target_body_sha256"] == digest(base.expected(e, va)), "existing extent")
            src = r["source"]
            if src["body_sha256"] == r["target_body_sha256"] or va == 0x1675ad0:
                record = dict(id=r["id"], start=va, length=end-va, offset=src["offset"], path=src["path"],
                              sha256=src["body_sha256"], aliases=alts)
                if va == 0x1675ad0:
                    held.append(record)
                else:
                    known.append(record)
                continue
        row, code = (codec.link if obj.relocations(i) else raw_method)(e, unit, i)
        if hits:
            require(row["unlinked_sha256"] == src["body_sha256"], "old source hash")
            row.update(id=r["id"], length=end-va, component=r["component"], dependency=r["dependency"],
                       prior_sha256=src["body_sha256"], status="upgrade")
        else:
            dep = "vendored-crates"
            if (unit, i, va) in DISPLAY:
                dep = "rust-alloc" if (unit, i) == (J, 9) else "rust-core"
            row.update(id=f"node115-clap-trait-{va:x}", end=end, dependency=dep, status="new")
        shifted = e.text[va-e.base+1:end-e.base+1]
        require(shifted != code, "one-byte shifted method")
        row.update(offset=len(data), aliases=alts, shifted_sha256=digest(shifted))
        groups[digest(obj.data(i))].append([row["id"], va, end-va, len(data), digest(code)])
        data.extend(code)
        rows.append(row)
    e.report["same_raw"] = {k: v for k, v in groups.items() if len(v) > 1}
    e.report.update(held=held, previously_covered=known)
    return rows, data


def align(e, rows, data, tmp):
    # Group adjacent measured FDEs. Each method has its own 16-byte
    # aligned input section. Stop before the next unrelated function.
    sets = []
    for row in rows:
        va = row["start"]
        item = dict(start=va, end=e.frames[va]["end"], offset=row["offset"])
        if not sets or va != (sets[-1][-1]["end"]+15)&-16:
            sets.append([])
        sets[-1].append(item)
    runs, image = [], bytearray()
    for layout in sets:
        first, stop = layout[0]["start"], (layout[-1]["end"]+15)&-16
        require([r["start"] for r in layout] == sorted(x for x in e.frames if first <= x < stop), "complete run")
        text = base.codec.uw.z.align_text(tmp, layout, data, first)
        require(text == e.text[first-e.base:stop-e.base], "adjacent text "+hex(first))
        body = sum(r["end"]-r["start"] for r in layout)
        runs.append(dict(first=first, stop=stop, methods=len(layout), offset=len(image), bytes=len(text),
                         padding=len(text)-body, sha256=digest(text)))
        image.extend(text)
    return runs, image


def rebuild(args, tmp):
    e = load(args)
    placement(e)
    tables(e)
    jump = constants(e)
    rows, data = measure(e)
    runs, text = align(e, rows, data, tmp)
    report = e.report
    report.update(helpers=e.helpers, records=rows, runs=runs, code_bytes=len(data),
                  code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-jump.bin": jump, "linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "clap-dir", "clap-ledger"):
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
