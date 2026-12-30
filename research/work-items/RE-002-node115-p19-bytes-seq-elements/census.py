"""Match serde_core 1.0.229 SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>::next_element_seed bodies
(rmp-serde 1.3.0 reading a msgpack bin as a sequence of u8; the element struct rejects an integer) compiled by the
RE-001-node115-foundation-bytes-visit-seq-cgu harness with complete node 115 functions.

census.py --generate DEPS   scan the post-LTO objects of a harness build, write records.json and bodies.bin
census.py --register        write the window shard and pin the evidence digests
census.py --verify          recheck every record against node 115 from the committed files
census.py --rebuild DEPS    require every committed body in a fresh harness build
"""
import argparse, bisect, collections, hashlib, json, re, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
from byte_progress import compare, load_registry
from objects import demangle, members, strip
from target import SHA, Target, operands
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-p19-bytesseqelem-"
SHARD = "research/byte-windows/dep-p19-bytes-seq-elements.json"
MIN = 16
ROLES = ("6custom",)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def upstream(name, obj="alt_state_decode"):
    """Crate whose source the function is: serde_core's value::SeqDeserializer::next_element_seed over copied bytes with the rmp-serde error."""
    if all(k in name for k in ("15SeqDeserializer", "6copied", "17next_element_seed", "9rmp_serde6decode5Error", "11PhantomData")):
        return "serde_core"
    return None


def element(name):
    """Last identifier of the PhantomData<T> argument in the v0 symbol: the element struct."""
    seg = name.split("11PhantomData", 1)[1]
    return last_ident(seg)


def last_ident(seg):
    out, i = None, 0
    while i < len(seg):
        m = re.match(r"(\d+)", seg[i:])
        if not m:
            i += 1
            continue
        n, j = int(m.group(1)), i + len(m.group(1))
        if seg[j:j + 1] == "_":
            j += 1
        word = seg[j:j + n]
        if len(word) == n and re.fullmatch(r"[A-Za-z_]\w*", word):
            out, i = word, j + n
        else:
            i = j
    return out


TEMPLATE = b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"  # rustc 1.95 format template of serde_core's invalid_type message


def template_ok(t, ops):
    """The one unnamed data reference must be serde_core's 'invalid type: {}, expected {}' format template."""
    rows = [o for o in ops if o.get("role", "").startswith("anon.")]
    return len(rows) == 1 and t.at(rows[0]["destination"], len(TEMPLATE)) == TEMPLATE


def expecting(t, ops):
    """Text written by the expecting() of the visitor vtable a body passes: mov (%rsi),%rdi; mov 8(%rsi),%rax; mov 0x18(%rax),%rax; lea s,%rsi; mov n,%edx; jmp *%rax."""
    for o in ops:
        f = t.ptr.get(o["destination"] + 0x18)
        if f is None:
            continue
        b = t.at(f, 26)
        if b[:14] == bytes.fromhex("488b3e488b4608488b4018488d35") and b[18:19] == bytes([0xba]) and b[23:25] == bytes.fromhex("ffe0"):
            s = f + 18 + struct.unpack_from("<i", b, 14)[0]
            return o["destination"], t.at(s, struct.unpack_from("<I", b, 19)[0]).decode("utf8", "replace")
    return None, None


COPY_IDS = ("node115-xcopy-", "node115-dcopy-")
COPY_SHARDS = ("research/byte-windows/exact-copies.json", "research/byte-windows/exact-copies-differing-callees.json")


def others():
    """Registered node115 windows this packet must not overlap. Bulk copy entries (xcopy/dcopy) are replaceable by a compiled body."""
    return [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)
            and not w["id"].startswith(COPY_IDS)]


def drop_copies(W):
    """Remove bulk copy entries whose extent this packet now registers from a compiled body."""
    mine = set((w["start"], w["end"]) for w in W)
    for rel in COPY_SHARDS:
        p = ROOT / rel
        d = json.loads(p.read_text(encoding="utf-8"))
        keep = [w for w in d["windows"] if not (w["id"].startswith(COPY_IDS) and (w["start"], w["end"]) in mine)]
        for w in d["windows"]:
            if w not in keep:
                print("replaces", w["id"])
        if len(keep) != len(d["windows"]):
            d["windows"] = keep
            p.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


def generate(deps):
    t = Target()
    reg = others()
    iv = sorted((w["start"], w["end"]) for w in reg)
    st = [x[0] for x in iv]
    lab = {w["start"]: w["label"] for w in reg}

    def free(a, b):
        i = bisect.bisect_right(st, a)
        return not (i and iv[i - 1][1] > a) and not (i < len(iv) and iv[i][0] < b)
    by = collections.defaultdict(list)
    for a, b in t.fde.items():
        if b - a >= MIN and free(a, b):
            by[b - a].append(a)
    best, refused = {}, {}
    for ob in members(deps):
        for _, nm, body, rels in ob.funcs():
            crate = upstream(nm, ob.name)
            if not crate or len(body) not in by or any(r[1] not in (2, 4, 9, 41, 42) for r in rels):
                continue
            field = set(i for r in rels for i in range(r[0], r[0] + 4))
            for va in by[len(body)]:
                tb = t.at(va, len(body))
                if any(x != y for i, (x, y) in enumerate(zip(body, tb)) if i not in field):
                    continue
                ops, why = operands(t, ob, rels, va)
                if ops is None:
                    refused[va] = why
                    continue
                clash = [x for x in ops if role(x, lab) == "other"]
                if clash:
                    refused[va] = "callee role: " + clash[0]["role"]
                    continue
                if not template_ok(t, ops):
                    refused[va] = "format template"
                    continue
                vt, text = expecting(t, ops)
                if text != "struct " + str(element(nm)):
                    refused[va] = "expecting text %r for element %s" % (text, element(nm))
                    continue
                shard = "serde_core"
                rec = dict(element=element(nm), vtable=vt, expecting=text, frame=struct.unpack_from("<I", t.at(va + 4, 4))[0], start=va, end=va + len(body), crate=crate, symbol=strip(nm), shard=shard, body=body, operands=ops,
                           function=demangle(nm).rsplit("::h", 1)[0],
                           relocations=[dict(offset=o, width=4, kind=k, addend=a) for o, k, s, a in rels])
                old = best.get(va)
                if not old or (shard, rec["symbol"]) < (old["shard"], old["symbol"]):
                    best[va] = rec
    blob, at, rows = bytearray(), {}, []
    for va, r in sorted(best.items()):
        b = r.pop("body")
        if b not in at:
            at[b] = len(blob)
            blob += b
        c = compare(b, t.at(va, len(b)), r["relocations"])
        assert c["relocation_qualified"]
        r.update(source_offset=at[b], source_body_sha256=digest(b), target_body_sha256=digest(t.at(va, len(b))),
                 raw_equal_bytes=c["raw_equal_bytes"], relocation_bytes=c["relocation_bytes"])
        rows.append(r)
    (HERE / "bodies.bin").write_bytes(blob)
    only = [dict(start=v, reason=w) for v, w in sorted(refused.items()) if v not in best]
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=SHA, refused=only, records=rows), indent=1) + "\n", encoding="utf-8")
    summary(rows)
    print("refused:", [(hex(x["start"]), x["reason"]) for x in only])


def role(x, lab):
    """Compare the role of a named callee with the registered label at its #115 destination."""
    want = next((r for r in ROLES if r in x.get("role", "")), None)
    label = lab.get(x["destination"], "")
    if want and label:
        x["label_role"] = "same" if want in label else "other" if any(r in label for r in ROLES) else "unnamed"
    elif want:
        x["label_role"] = "unregistered"
    return x.get("label_role")


def counts(rows):
    c = collections.Counter(x["label_role"] for r in rows for x in r["operands"] if "label_role" in x)
    return (len(rows), sum(r["end"] - r["start"] for r in rows), sum(r["raw_equal_bytes"] for r in rows),
            sum(r["relocation_bytes"] for r in rows), len(set(r["source_body_sha256"] for r in rows)), dict(sorted(c.items())))


def summary(rows):
    k = counts(rows)
    print("%d windows, %d bytes, %d raw-equal, %d relocation-field bytes, %d distinct bodies, 0 other differences" % k[:5])
    print("named callees against registered labels:", k[5])


def readme(rows):
    k = counts(rows)
    roles = ", ".join("%d %s" % (v, n) for n, v in k[5].items())
    text = ("Counts from `census.py --verify` (see `offline.log`): %s windows, %s bytes, %s raw-equal bytes, %s bytes of "
            "relocation fields, %s distinct compiled bodies, and no other differing byte. " % tuple(format(x, ",") for x in k[:5])
            + "Callee roles against registered labels: " + roles + ".")
    mark = chr(10) + chr(35) * 2 + " "
    p = HERE / "README.md"
    head, rest = p.read_text(encoding="utf-8").split(mark + "Result" + chr(10), 1)
    rest = rest.split(mark, 1)[1]
    p.write_text(head + mark + "Result" + chr(10) * 2 + text + chr(10) + mark + rest, encoding="utf-8")


def load():
    return json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]


def verify():
    t = Target()
    blob = (HERE / "bodies.bin").read_bytes()
    rows = load()
    for r in rows:
        n = r["end"] - r["start"]
        b, x = blob[r["source_offset"]:r["source_offset"] + n], t.at(r["start"], n)
        assert t.fde.get(r["start"]) == r["end"], "not a complete FDE"
        assert digest(b) == r["source_body_sha256"] and digest(x) == r["target_body_sha256"], "digest"
        c = compare(b, x, r["relocations"])
        assert c["relocation_qualified"] and c["raw_equal_bytes"] == r["raw_equal_bytes"], "bytes"
        for o in r["operands"]:
            if "constant" in o:
                assert t.at(o["destination"], len(o["constant"])) == o["constant"].encode("latin1"), "constant"
            if "location" in o:
                assert t.location(o["destination"]) == tuple(o["location"]), "location"
        assert template_ok(t, r["operands"]), "template"
        assert expecting(t, r["operands"]) == (r["vtable"], "struct " + r["element"]) == (r["vtable"], r["expecting"]), "visitor"
    for a, b in zip(rows, rows[1:]):
        assert a["end"] <= b["start"], "overlap"
    summary(rows)
    return rows


def rebuild(deps):
    have = set(digest(b) for ob in members(deps) for _, _, b, _ in ob.funcs())
    need = set(r["source_body_sha256"] for r in load())
    assert need <= have, f"{len(need - have)} bodies not reproduced"
    print(f"rebuild reproduces all {len(need)} bodies")


# Component of each element struct (callers and RE-001 owners.tsv); see README.
COMPONENT = {"SettledOutcomeHistory": "exchange", "OutcomeTracker": "exchange"}


def register():
    W = []
    for i, r in enumerate(verify()):
        W.append(dict(id=PREFIX + "%x" % r["start"], component=COMPONENT[r["element"]], dependency="vendored-crates", target="node115",
                      label="serde_core 1.0.229 <SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error> as SeqAccess>::next_element_seed::<PhantomData<%s>> (rmp-serde 1.3.0 bin read as a u8 sequence; %s rejects the integer, visitor vtable %#x) (%#x)" % (r["element"], r["element"], r["vtable"], r["start"]),
                      start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                      source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                                  length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
                      source_kind="published-crate rebuild (serde_core 1.0.229, rmp-serde 1.3.0) in the RE-001-node115-foundation-bytes-visit-seq-cgu harness, 2 codegen units",
                      boundary_basis="Complete .eh_frame .text FDE and whole rustc 1.95.0 STT_FUNC after ThinLTO",
                      evidence=REL + "/records.json",
                      relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=W), indent=1) + "\n", encoding="utf-8")
    drop_copies(W)
    p = ROOT / "research/byte-windows.json"
    m = json.loads(p.read_text(encoding="utf-8"))
    if SHARD not in m["shards"]:
        m["shards"].append(SHARD)
    for f in ("bodies.bin", "records.json"):
        m["evidence_sha256"][REL + "/" + f] = digest((HERE / f).read_bytes())
    p.write_text(json.dumps(m, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    readme(load())
    print("registered", len(W))


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--generate")
    a.add_argument("--rebuild")
    a.add_argument("--register", action="store_true")
    a.add_argument("--verify", action="store_true")
    a = a.parse_args()
    if a.generate:
        generate(a.generate)
    if a.rebuild:
        rebuild(a.rebuild)
    if a.register:
        register()
    elif a.verify:
        verify()
