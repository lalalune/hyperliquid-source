"""RE-007 #3916: compare 12 more serde field visitors of node #115 with a clean Rust build. The captured file is read, never run.

python3 verify.py            check the committed bodies, records and bindings, with negative controls
python3 verify.py --rebuild  also build twice in empty directories and compare with the committed files
python3 verify.py --write    build twice and rewrite bodies.bin and records.json

For each window: complete .eh_frame range, equal bytes outside the relocation fields, and every relocation bound in the
target: constants by content, jump tables entry by entry, bcmp through its GOT slot. The caller instruction must reach
the function, and where the caller loads the type name that text is checked too."""
import argparse, hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "rustc", "-q", "--release", "--locked", "--offline", "--", "--emit=obj"]
WIDTH = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}
u = struct.unpack_from


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(sha(self.data) == SHA, "wrong target digest")
        self.secs = [s for s in sections(self.data) if s["address"] and s["name"] not in (".bss", ".tbss")]
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}
        at = {s["name"]: s for s in self.secs}
        rows = list(struct.iter_unpack("<QQq", self.read(at[".rela.dyn"]["address"], at[".rela.dyn"]["size"])))
        self.relative = {o: a for o, i, a in rows if i == 8}
        self.imports = {}
        for o, i, _ in rows:
            if i & 0xFFFFFFFF == 6:
                n = u("<I", self.read(at[".dynsym"]["address"] + 24 * (i >> 32), 4))[0]
                self.imports[o] = self.read(at[".dynstr"]["address"] + n, 40).split(b"\0")[0].decode()

    def read(self, va, size):
        for s in self.secs:
            if s["address"] <= va and va + size <= s["address"] + s["size"]:
                p = s["offset"] + va - s["address"]
                return self.data[p:p + size]
        raise ValueError(f"{va:#x} is outside the image")

    def rel32(self, va):
        return va + 4 + u("<i", self.read(va, 4))[0]


def build():
    """{(module, function): (body, relocations)}; each relocation carries its referent from the object."""
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp + "/target", CARGO_HOME=tmp + "/home", RUSTFLAGS="", CARGO_INCREMENTAL="0")
        subprocess.run(BUILD, cwd=HERE / "harness", env=env, check=True, capture_output=True)
        obj, = Path(tmp, "target/release/deps").glob("*.o")
        b = obj.read_bytes()
    off, count = u("<Q", b, 40)[0], u("<H", b, 60)[0]
    secs = [u("<IIQQQQIIQQ", b, off + i * 64) for i in range(count)]
    tab = next(s for s in secs if s[1] == 2)
    strings = secs[tab[6]][4]
    syms = []
    for p in range(tab[4], tab[4] + tab[5], 24):
        n, info, _, sec, value, size = u("<IBBHQQ", b, p)
        syms.append((b[strings + n:b.index(b"\0", strings + n)].decode(), info, sec, value, size))
    rela = {}
    for s in secs:
        if s[1] == 4:
            rela[s[7]] = sorted((o, i & 0xFFFFFFFF, a, i >> 32) for o, i, a in struct.iter_unpack("<QQq", b[s[4]:s[4] + s[5]]))
    out = {}
    for name, info, sec, value, size in syms:
        m = re.match(r"_ZN\d+serde_field_visitors_3\d+([a-z0-9_]+?)\d+(visit_(?:str|bytes)_(?:json|rmp))17h", name)
        if info & 15 != 2 or not size or not m:
            continue
        body = b[secs[sec][4] + value:secs[sec][4] + value + size]
        out[m.group(1), m.group(2)] = (body, [referent(b, secs, syms, rela, sec, value, size, x)
                                              for x in rela.get(sec, []) if value <= x[0] < value + size])
    return out


def referent(b, secs, syms, rela, sec, value, size, entry):
    o, kind, addend, index = entry
    name, _, where, at, _ = syms[index]
    r = {"offset": o - value, "width": WIDTH[kind], "kind": kind, "addend": addend}
    base = at + addend + 4
    if where == 0:
        r["import"] = name
    elif where in rela:
        rows, entries = {x[0]: x for x in rela[where]}, []
        while base + 4 * len(entries) in rows:
            _, rk, ra, ri = rows[base + 4 * len(entries)]
            dest = syms[ri][3] + ra - 4 * len(entries) - value
            if rk != 2 or syms[ri][2] != sec or not 0 <= dest < size:
                break
            entries.append(dest)
        r["jump_table"] = entries
    else:
        require(secs[where][9] or base == 0, "constant inside an unsplit section")
        r["constant"] = b[secs[where][4] + base:][:secs[where][9] or secs[where][5]].hex()
    return r


def bind(t, w, body, rels):
    start, end = w["start"], w["end"]
    require(t.fdes.get(start) == end, f"{start:#x} is not a complete FDE")
    want = t.read(start, end - start)
    require(len(body) == len(want), f"{start:#x} extent")
    result = compare(body, want, [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in rels])
    require(result["relocation_qualified"] and not result["non_relocation_difference_offsets"], f"{start:#x} differs")
    for r in rels:
        at = start + r["offset"]
        va = t.rel32(at)
        if "import" in r:
            require(t.imports.get(va) == r["import"], f"{at:#x} import")
        elif "jump_table" in r:
            table = r["jump_table"]
            got = [va + u("<i", t.read(va + 4 * i, 4))[0] - start for i in range(len(table))]
            require(len(table) > 1 and got == table, f"{at:#x} jump table")
        else:
            c = bytes.fromhex(r["constant"])
            require(len(c) >= 8 and t.read(va, len(c)) == c, f"{at:#x} constant")
    site, caller = w["call_site"], w["caller"]
    require(t.read(site, 1) == b"\xe8" and t.rel32(site + 1) == start and caller <= site < t.fdes[caller], "caller")
    e = w["type_site"]
    if e:
        host = e.get("decoder", caller)
        if "decoder" in e:
            at = e["decoder_call_site"]
            require(t.read(at, 1) == b"\xe8" and t.rel32(at + 1) == caller and host <= at < t.fdes[host], "decoder call")
        require(host <= e["site"] < t.fdes[host] and t.rel32(e["site"] + 3) == e["slot"], "type site")
        text = t.read(t.relative[e["slot"]], len(e["text"])).decode()
        require(text == e["text"] and text.startswith(("struct " + w["type"] + " with ", "struct variant " + w["type"] + " with ")), "type text")
    return result


def controls(t, w, body, rels):
    """Every change must be rejected. Returns how many were tried."""
    masked = {i for r in rels for i in range(r["offset"], r["offset"] + r["width"])}
    free = next(i for i in range(len(body)) if i not in masked)
    cases = [(w, body[:free] + bytes([body[free] ^ 1]) + body[free + 1:], rels), (w, body[:-1], rels),
             (dict(w, call_site=w["call_site"] + 5), body, rels)]
    for i, r in enumerate(rels):
        if "jump_table" in r:
            bad = dict(r, jump_table=[r["jump_table"][0] + 1] + r["jump_table"][1:])
        elif "constant" in r:
            bad = dict(r, constant=bytes(x ^ 1 for x in bytes.fromhex(r["constant"])).hex())
        else:
            bad = dict(r)
            bad["import"] = "memcpy"
        cases.append((w, body, rels[:i] + [bad] + rels[i + 1:]))
    for case in cases:
        try:
            bind(t, *case)
        except (ValueError, KeyError):
            continue
        raise SystemExit("accepted a corrupted " + hex(w["start"]))
    return len(cases)


def rebuild(t, windows, write):
    built = build()
    require(built == build(), "nondeterministic build")
    blob, records, offsets = bytearray(), [], {}
    for w in windows:
        key = (w["module"], w["function"])
        body, rels = built[key]
        if key not in offsets:
            offsets[key] = len(blob)
            blob += body
        result = bind(t, w, body, rels)
        records.append({"id": "node115-serde-fields-" + format(w["start"], "x"), "start": w["start"], "end": w["end"],
                        "function": "::".join(key), "source_offset": offsets[key], "source_body_sha256": sha(body),
                        "target_body_sha256": sha(t.read(w["start"], len(body))),
                        "raw_equal_bytes": result["raw_equal_bytes"], "relocations": rels})
    text = json.dumps({"target_sha256": SHA, "build": BUILD, "records": records}, indent=1) + "\n"
    if write:
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "records.json").write_text(text)
    require((HERE / "bodies.bin").read_bytes() == blob and (HERE / "records.json").read_text() == text, "build differs from committed files")
    print("two clean builds agree with bodies.bin and records.json:", " ".join(BUILD))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    t, windows = Target(), json.loads((HERE / "windows.json").read_text())
    if args.rebuild or args.write:
        rebuild(t, windows, args.write)
    blob = (HERE / "bodies.bin").read_bytes()
    records = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)["records"]
    require([(r["start"], r["end"]) for r in records] == [(w["start"], w["end"]) for w in windows], "window list")
    rejected, per, kinds = 0, {}, {}
    for w, r in zip(windows, records):
        size = w["end"] - w["start"]
        body = blob[r["source_offset"]:r["source_offset"] + size]
        require(sha(body) == r["source_body_sha256"], "body digest")
        require(bind(t, w, body, r["relocations"])["raw_equal_bytes"] == r["raw_equal_bytes"], "raw count")
        rejected += controls(t, w, body, r["relocations"])
        for key in ((w["component"], w["type"]), ("total", "")):
            row = per.setdefault(key, [0, 0, 0])
            for i, v in enumerate((1, size, r["raw_equal_bytes"])):
                row[i] += v
        for x in r["relocations"]:
            k = next(k for k in ("import", "jump_table", "constant") if k in x)
            kinds[k] = kinds.get(k, 0) + 1
    print("target", SHA)
    print("component type functions bytes raw_equal_bytes")
    for (component, name), row in sorted(per.items()):
        print(component, name, *row)
    print("no difference outside relocation fields; relocations bound:", kinds)
    print("type name loaded by the caller or by the decoder that calls it:", sum(bool(w["type_site"]) for w in windows), "of", len(windows))
    print("corrupted inputs rejected:", rejected)


if __name__ == "__main__":
    main()
