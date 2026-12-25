"""Predict whole drop sections. No predecessors, reference bodies, previous placements or result hashes."""
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "research/work-items/RE-009-i3910-wave540")
from inputs import NODE, check, encode, hidden, sha, u

HERE = Path(__file__).resolve().parent
DRIVER = Path("research/work-items/RE-009-i3910-errors41/compiler.json")
FRESH = HERE/"rocks.json"
PRIMARY = {0x14cb790: 114, 0x14cb850: 101, 0x169af40: 114, 0x2a01a40: 183, 0x4ecddc0: 114}
# Same typed receiver and method-size families elsewhere in the image. No registry changes.
PEERS = {0x16bfa30: 114, 0x3f46c20: 101, 0x3f46c90: 114, 0x477a990: 114, 0x477aa10: 101,
         0x4ecdcc0: 101}
SCOPE = PRIMARY | PEERS


def unique(values, msg):
    found = list(values)
    check(len(found) == 1, msg + " " + str(found))
    return found[0]


def inputs():
    check(sha(DRIVER.read_bytes()) == "10325e81d3c06284733a0e31657e759eed88e421ebf93d16cdeb16419b7178fa",
          "errors41 compiler input")
    check(sha(FRESH.read_bytes()) == "fce76b661df279906e62ad39cadd74688e9fd6fbe621acae4ac476ab258fd76f",
          "fresh RocksDB compiler input")
    driver, extra = json.loads(DRIVER.read_bytes()), json.loads(FRESH.read_bytes())
    models = {"string": driver["main"]["types"]["string"], "io": driver["main"]["types"]["io"],
              "short": driver["short"]["types"]["string"], "rocks": extra["types"]["rocks"]}
    for label in ("string", "io", "short"):
        models[label]["lazy"] = extra["driver"]["short" if label == "short" else "main"]["helper"]
    return models, extra["driver"]["short"], driver["control"]["types"]["io"]


def role(f):
    return f["kind"], f["symbol"]


def raw(m):
    b = bytes.fromhex(m["body"])
    check(len(b) == m["size"] and sha(b) == m["sha256"], "whole compiler section")
    used = set()
    for f in m["fields"]:
        o = f["offset"]
        check(f["kind"] in (2, 4, 9) and f["addend"] == -4 and f["symbol"]
              and 0 <= o <= len(b)-4 and b[o:o+4] == bytes(4) and not used.intersection(range(o, o+4)),
              "ET_REL displacement")
        used.update(range(o, o+4))
    return b


def displacements(code, m):
    masked = bytearray(code)
    for f in m["fields"]:
        o = f["offset"]
        masked[o:o+4] = bytes(4)
    return [k for k, (x, y) in enumerate(zip(raw(m), masked, strict=True)) if x != y]


def frame_delta(t, a, m):
    node = {k: b.hex() if isinstance(b, bytes) else b for k, b in t.frame(a).items() if k != "start"}
    node = json.loads(json.dumps(node))
    src = m["frame"]
    diffs = [k for k in sorted(set(node) | set(src)) if node.get(k) != src.get(k)]
    out = dict(differences=diffs)
    if "cfa" in diffs:
        x, y = bytes.fromhex(src["cfa"]), bytes.fromhex(node["cfa"])
        i, j = u.program_end(x), u.program_end(y)
        out.update(program_equal=x[:i] == y[:j] and not any(x[i:]+y[j:]),
                   terminal_nops=[len(x)-i, len(y)-j])
    return out


def edge(a, code, f):
    pos = f["offset"]
    return a + pos - f["addend"] + struct.unpack_from("<i", code, pos)[0]


def resolve(records):
    check(len({r["origin"] for r in records}) >= 2, "two disjoint role witnesses")
    return unique({r["target"] for r in records}, "conflicting symbol placements")


def link(addr, m, by_role):
    result = bytearray(raw(m))
    fields = []
    for f in m["fields"]:
        records = by_role[role(f)]
        dest = resolve(records)
        offset = f["offset"]
        struct.pack_into("<i", result, offset, dest+f["addend"]-addr-offset)
        fields.append(dict(f, destination=hex(dest), witnesses=records))
    return bytes(result), fields


class Redacted:
    def __init__(self, fill):
        self.t = hidden({a: dict(length=n) for a, n in SCOPE.items()}, fill)
        self.rel = {}
        self.reverse = defaultdict(list)
        for slot, info, add in self.relocs(".rela.dyn"):
            if info == 8:
                check(slot not in self.rel, "unique RELATIVE")
                self.rel[slot] = add
                self.reverse[add].append(slot)
        self.starts = defaultdict(list)
        for a, fde in self.t.fdes.items():
            self.starts[fde["end"]-a].append(a)
        self.copies = {}
        self.methods = {}

    def relocs(self, section):
        s = self.t.secs[section]
        return struct.iter_unpack("<QQq", self.t.data[s["offset"]:s["offset"]+s["size"]])

    def read(self, a, n, section):
        lo = self.t._offset(section, a)
        check(n > 0 and self.t._offset(section, a+n-1) == lo+n-1, "bounded section")
        return self.t.data[lo:lo+n]

    def occurrences(self, literal):
        s = self.t.secs[".rodata"]
        data = self.t.data
        k, end = s["offset"], s["offset"] + s["size"]
        while (k := data.find(literal, k, end)) != -1:
            yield k - s["offset"] + s["address"]
            k += 1

    def words(self, a, count, literal=()):
        buf = self.read(a, count*8, ".data.rel.ro")
        result = []
        for i, (n,) in enumerate(struct.iter_unpack("<Q", buf)):
            pos = a+i*8
            if i in literal:
                check(pos not in self.rel, "unrelocated layout")
                result.append(n)
            else:
                check(not n and pos in self.rel, "native RELATIVE")
                result.append(self.rel[pos])
        return result

    def body(self, a):
        check(a in self.t.fdes and a not in SCOPE, "disjoint complete FDE " + hex(a))
        n = self.t.fdes[a]["end"]-a
        check(all(a+n <= p or a >= p+size for p, size in SCOPE.items()), "no held overlap")
        return self.read(a, n, ".text")

    def witness(self, a, m, name, record):
        b = self.body(a)
        check(len(b) == m["size"] and not displacements(b, m), name + " compiler shape " + hex(a))
        d = frame_delta(self.t, a, m)
        record[name] = dict(address=hex(a), length=len(b), compiler_sha256=m["sha256"], sha256=sha(b),
                            frame=d)
        return [edge(a, b, f) for f in m["fields"]]

    def dyn(self, a, m, name, log):
        words = self.words(a, 11, (1, 2))
        check(words[1:3] == m["layout"], "compiler dyn Error layout")
        display = self.words(words[5], 4, (1, 2))
        check(display == words[:3]+[words[4]], "dyn Display consistency")
        getter = self.witness(words[7], m["type_id"], name + "_getter", log)
        return words, self.read(unique(getter, "getter literal"), 16, ".rodata").hex()

    def matching(self, model):
        key = (model["sha256"], tuple(f["offset"] for f in model["fields"]))
        if key not in self.copies:
            self.copies[key] = [a for a in self.starts[model["size"]] if not displacements(self.body(a), model)]
        return self.copies[key]

    def constructor(self, table, m):
        candidates = self.matching(m)
        f = m["fields"][0]
        check(f["kind"] == 2, "constructor ErrorVTable address")
        return unique((a for a in candidates if edge(a, self.body(a), f) == table), "one matching constructor")

    def unwind(self):
        sym = list(self.t._symtab(".dynsym", ".dynstr"))
        slot = unique((a for a, info, add in self.relocs(".rela.plt") if info & 0xffffffff == 7
                       and not add and sym[info >> 32][0] == "_Unwind_Resume"), "JUMP_SLOT")
        plt = self.t.secs[".plt"]
        def selects(a):
            b = self.read(a, 16, ".plt")
            return b[:2] == b"\xff\x25" and a+6+struct.unpack_from("<i", b, 2)[0] == slot
        stub = unique(filter(selects, range(plt["address"], plt["address"]+plt["size"], 16)), "Resume PLT")
        return slot, stub


    def inspect(self, a, models, typed, control):
        table = unique(self.reverse[a], "only source of root pointer")
        slots = self.words(table, 6)
        check(slots[0] == a and len(set(slots)) == 6, "ErrorVTable")
        # The common method ABIs select inner dyn Error, outer dyn Error and downcast TypeId.
        ids = []
        for k in (1, 2, 3):
            m = models["string"]["methods"][k]
            check(all(raw(v["methods"][k]) == raw(m) for v in models.values()), "shared method ABI")
            ids.append(unique(self.witness(slots[k], m, "shared", {}), "method reference"))
        inner, outer, down = ids
        cast = self.read(down, 16, ".rodata").hex()
        mid = [self.words(t, 11, (1, 2))[7] for t in (inner, outer)]
        got = []
        for addr in mid:
            model = models["string"]["inner"]["type_id"]
            ptr = unique(self.witness(addr, model, "getter", {}), "TypeId address")
            got.append(self.read(ptr, 16, ".rodata").hex())
        actual = [*got, cast]
        expected = {label: [m["inner"]["type_id"]["literal"], m["outer"]["type_id"]["literal"],
                            m["methods"][3]["literal"]] for label, m in models.items()}
        matches = [label for label, identity in expected.items() if identity == actual
                   and models[label]["methods"][0]["size"] == SCOPE[a]]
        if matches:
            label = unique(matches, "typed and complete FDE")
            check(label != "rocks", "RocksDB rebuild metadata changed")
        else:
            # Restricted structural hypothesis. Never accept an arbitrary ID swap.
            check(actual[0] == actual[2] and actual[0] != actual[1] and SCOPE[a] == 114,
                  "nontransparent 24-byte error candidate")
            label = "rocks"
        m = models[label]
        log = {}
        branches = [self.witness(addr, method, role_name, log) for addr, method, role_name in
                    zip(slots[1:], m["methods"][1:], ("borrow", "boxed", "cast", "front", "trace"), strict=True)]
        check([x[0] for x in branches[:3]] == ids, "method slots")
        iw, ti = self.dyn(inner, m["inner"], "inner", log)
        ow, to = self.dyn(outer, m["outer"], "outer", log)
        check([ti, to] == got, "both trait vtables")
        cleanup = ow[0]
        ctor = self.constructor(table, m["construct"])
        ctor_refs = self.witness(ctor, m["construct"], "construct", log)
        cleanup_refs = self.witness(cleanup, m["cleanup"], "cleanup", log)
        check(any(addr == cleanup and f["symbol"] in m["cleanup"]["names"]
                  for f, addr in zip(m["construct"]["fields"], ctor_refs, strict=True)),
              "boxed and constructor unwind agree")
        root = m["methods"][0]
        keys = {role(f) for f in root["fields"]}
        by_role = defaultdict(list)

        def capture(name, start, source, refs):
            for f, dest in zip(source["fields"], refs, strict=True):
                if role(f) in keys:
                    by_role[role(f)].append(dict(origin=name, address=hex(start+f["offset"]), target=dest))

        capture("front", slots[4], m["methods"][4], branches[3])
        capture("cleanup", cleanup, m["cleanup"], cleanup_refs)
        capture("constructor", ctor, m["construct"], ctor_refs)
        helper = m["lazy"]
        first = role(root["fields"][0])
        check(first[1] in helper["names"], "root helper is named compiler function")
        direct = resolve(by_role[first])
        helpers = self.matching(helper)
        check(direct in helpers, "helper mask")
        helper_refs = self.witness(direct, helper, "helper", log)
        capture("helper", direct, helper, helper_refs)
        slot, stub = self.unwind()
        by_role[(4, "_Unwind_Resume")].append(dict(origin="JUMP_SLOT", address=hex(slot), target=stub))
        extra = dict(helper_alternatives=list(map(hex, helpers)))
        if label == "rocks":
            debug_refs = self.witness(iw[3], m["debug"], "payload_debug", log)
            check(m["literals"] == ["Error", "message"] and all(
                self.read(addr, len(text), ".rodata") == text.encode()
                for addr, text in zip(debug_refs[:2], m["literals"], strict=True)), "RocksDB field literals")
            extra["debug_literals"] = dict(zip(m["literals"], map(hex, debug_refs[:2]), strict=True))
            self.witness(iw[8], m["description"], "description", log)
            drop_refs = self.witness(iw[0], m["inner_drop"], "payload_drop", log)
            capture("inner drop", iw[0], m["inner_drop"], drop_refs)
            conv = m["convert"]
            call = unique((f for f in conv["fields"] if f["symbol"] in m["construct"]["names"]), "From roles")
            source = unique((at for at in self.matching(conv) if edge(at, self.body(at), call) == ctor),
                            "From<rocksdb::Error>")
            capture("From", source, conv, self.witness(source, conv, "From", log))
        if label == "io":
            io = unique({role(f) for f in root["fields"] if "std..io..error" in f["symbol"]}, "io symbol")
            for kind, off in (("inner Error", inner), ("inner Display", iw[5])):
                by_role[io].append(dict(origin=kind, address=hex(off), target=self.rel[off]))
            payload = self.body(iw[0])
            trials = {}
            for variant, trial in (("main", m), ("control", control)):
                for mode in ("payload", "exceptional_payload"):
                    p = trial[mode][0]
                    trials[variant+"_"+mode] = dict(size=p["size"], sha256=p["sha256"],
                        differences=displacements(payload, p) if len(payload) == p["size"] else None)
            extra["io_payload"] = dict(start=hex(iw[0]), size=len(payload), sha256=sha(payload), trials=trials)
        if label == "short":
            msg, loc = typed["message"], typed["location"]
            text, path = msg["literal"].encode(), loc["file"].encode()
            options = list(self.occurrences(text))
            paths = list(self.occurrences(path))
            blob = bytes.fromhex(loc["body"])
            sites = [p for ptr in paths for p in self.reverse[ptr]
                     if self.read(p, len(blob), ".data.rel.ro") == blob]
            chosen_msg = resolve(by_role[2, msg["symbol"]])
            chosen_loc = resolve(by_role[2, loc["symbol"]])
            check(chosen_msg in options and chosen_loc in sites, "compiler panic constants")
            extra["literal"] = dict(message=hex(chosen_msg), location=hex(chosen_loc),
                                    file=hex(self.rel[chosen_loc]), messages=list(map(hex, options)),
                                    locations=list(map(hex, sites)))
        placed, fields = link(a, root, by_role)
        # A different same-shaped helper or duplicate literal is not sufficient.
        checks = []
        for key in sorted(keys):
            group = by_role[key]
            shifted = [dict(group[0], target=group[0]["target"]+1), *group[1:]]
            for trial in (shifted, group[:1]):
                try:
                    resolve(trial)
                except ValueError:
                    continue
                raise ValueError("single or contradictory role admitted")
            checks.append(dict(role=key, witnesses=len({r["origin"] for r in group})))
        got_slots = {}
        for f in fields:
            if f["kind"] == 9:
                where = int(f["destination"], 16)
                check(self.read(where, 8, ".got") == bytes(8) and where in self.rel,
                      "symbolic GOT slot")
                dest = self.rel[where]
                got_slots[f["symbol"]] = [hex(where), hex(dest), len(self.body(dest))]
        return dict(root=hex(a), primary=a in PRIMARY, profile=label, fields=fields,
                    compiler_sha256=root["sha256"], placed_sha256=sha(placed), length=len(placed),
                    table=hex(table), slots=list(map(hex, slots)), inner=hex(inner), outer=hex(outer),
                    inner_words=list(map(hex, iw)), outer_words=list(map(hex, ow)),
                    type_ids=dict(expected=expected[label], actual=actual, exact=expected[label] == actual),
                    siblings=log, constraints=checks, slots_resolved=got_slots, **extra)


def predict(fill):
    models = inputs()
    view = Redacted(fill)
    records = [view.inspect(a, *models) for a in SCOPE]
    return dict(target_sha256=NODE, errors41=sha(DRIVER.read_bytes()), compiler=sha(FRESH.read_bytes()),
                withheld=[hex(a) for a in SCOPE], records=records)


def blind():
    plan = predict(0xa5)
    check(plan == predict(0xcc), "fill-dependent prediction")
    print("PASS predictions", len(plan["records"]), "full FDEs redacted twice", sha(encode(plan)))
    for r in plan["records"]:
        print("primary" if r["primary"] else "held-out", r["root"], r["profile"],
              len(r["fields"]), "fields", r["placed_sha256"])
    return plan


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(encode(blind()))

