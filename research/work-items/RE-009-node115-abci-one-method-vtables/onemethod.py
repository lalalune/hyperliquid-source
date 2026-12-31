"""Compare the 32-byte one-method trait-object vtables named only by abci code with rustc 1.95.0 vtables of stand-in
types that have the same (drop, size, align) layout. Companion of RE-009-node115-abci-visit-descriptors (its helpers).

A candidate is a 32-byte .data.rel.ro object [drop_in_place or 0, size, align, method] whose method slot is a RELATIVE
word to the start of a registered abci code window, with no other relocation word in it.

  onemethod.py --scan        candidates.json and crate/src/lib.rs
  onemethod.py --build DIR   compile crate/src/lib.rs with rustc 1.95.0 into DIR/model.o
  onemethod.py --objects DIR model.bin, model.json (one 32-byte vtable per layout)
  onemethod.py --verify      check candidates.json and the model against node 115 (default)
  onemethod.py --register    write the data-window shard and pin the evidence
The capture is read as data and never run.
"""
import argparse, bisect, collections, io, json, re, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-visit-descriptors"))
import visitdesc as V  # noqa: E402

ROOT, SHA, NL, digest, at, layout = V.ROOT, V.SHA, V.NL, V.digest, V.at, V.layout
REL = "research/work-items/RE-009-node115-abci-one-method-vtables"
SHARD = "research/data-windows/fp-abci-one-method-vtables.json"
RUSTC = [x if x != "visitdesc" else "onemethod" for x in V.RUSTC]
N = 32


def words(node, va):
    return {o - va: node.rela[o] for o in range(va, va + N) if o in node.rela}


def shape(node, va):
    w = words(node, va)
    if set(w) - {0, 0x18} or 0x18 not in w or w[0x18][0] != 8 or (0 in w and w[0][0] != 8):
        return None
    raw = node.read(va, N)
    size, align = struct.unpack_from("<QQ", raw, 8)
    if not (align and align & (align - 1) == 0 and align <= 4096 and size < 1 << 24 and size % align == 0):
        return None
    drop = w[0][1] if 0 in w else None
    if drop is None and raw[:8] != bytes(8):
        return None
    if drop is not None and not (node.text[0] <= drop < node.text[1]):
        return None
    return drop, size, align, w[0x18][1]


def scan():
    node = V.Node()
    V.SHARD = SHARD
    code, data = V.registry()
    cs, ds = [c[0] for c in code], [d[0] for d in data]
    cands = []
    for va in range(node.relro[0], node.relro[1] - N, 8):
        s = shape(node, va)
        if s:
            wm = at(code, cs, s[3])
            if wm and wm[0] == s[3] and wm[3] == "abci":
                cands.append((va, s, wm))
    want = {c[0] for c in cands}
    inner = {o: va for va in want for o in range(va + 8, va + N, 8)}
    nxt = {va + N: va for va in want}
    split, follow = collections.defaultdict(set), set()
    for o, (t, a) in node.rela.items():
        if a in inner:
            split[inner[a]].add(hex(a))
        if a in nxt:
            follow.add(nxt[a])
    lo, hi = node.text
    body = node.read(lo, hi - lo)
    refs = collections.defaultdict(list)
    for m in re.finditer(rb"[\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", body):
        i = m.start() + 3
        dest = lo + i + 4 + struct.unpack_from("<i", body, i)[0]
        if dest in inner:
            split[inner[dest]].add(hex(dest))
        if dest in nxt:
            follow.add(nxt[dest])
        if dest in want:
            w = at(code, cs, lo + m.start())
            refs[dest].append(dict(site=hex(lo + m.start()), window=w and w[2], component=w and w[3], dependency=w and w[4]))
    out = []
    for va, (drop, size, align, meth), wm in cands:
        k = bisect.bisect_left(ds, va + N) - 1
        cover = []
        while k >= 0 and data[k][0] < va + N:
            if data[k][1] > va:
                cover.append(data[k][2])
            k -= 1
        tail = va + N in node.rela and va not in follow
        owners = sorted({(r["component"], r["dependency"]) for r in refs[va]}, key=str)
        state = ("covered" if cover else "misframed" if split[va] or tail else
                 "kept" if refs[va] and owners == [("abci", None)] else "dropped")
        relocs = ([dict(offset=0, width=8, kind=8, addend=drop)] if drop is not None else []) + [
            dict(offset=0x18, width=8, kind=8, addend=meth)]
        out.append(dict(address=hex(va), size=N, layout=layout(drop is not None, size, align), item_size=size,
                        item_align=align, method=[hex(meth), wm[2]], code_references=refs[va],
                        inner_references=sorted(split[va]), next_word_relocated_unreferenced=tail, owners=owners,
                        covered_by=cover, state=state, target_body_sha256=digest(node.read(va, N)), relocations=relocs))
    c = collections.Counter(r["state"] for r in out)
    print(len(out), "one-method objects with the method slot at an abci window start;", dict(sorted(c.items())))
    for r in out:
        if r["state"] in ("dropped", "misframed"):
            print(r["state"], r["address"], r["layout"], r["method"][1], "owners", r["owners"], "inner", r["inner_references"],
                  "tail", r["next_word_relocated_unreferenced"])
    kept = [r for r in out if r["state"] == "kept"]
    for r in kept:
        print("kept", r["address"], r["layout"], r["method"][1], "refs", len(r["code_references"]))
    lay = sorted({(r["layout"][0] == "d", r["item_size"], r["item_align"]) for r in kept})
    print(len(kept), "kept,", N * len(kept), "B, in", len(lay), "layouts")
    (HERE / "candidates.json").write_text(json.dumps(json.loads(json.dumps(dict(target_sha256=SHA, records=out), sort_keys=True)), indent=1, sort_keys=True) + NL)
    (HERE / "crate/src").mkdir(parents=True, exist_ok=True)
    (HERE / "crate/src/lib.rs").write_text(crate_source(lay))


def crate_source(lays):
    H = chr(35)
    L = ["//! Stand-in item types for the one-method vtables of RE-009-node115-abci-one-method-vtables.",
         "//! One type per (drop, size, align) layout; only the vtable words drop, size and align are compared.",
         "pub trait One {", "    fn call(&self, out: &mut Vec<u8>);", "}"]
    for drop, size, align in lays:
        n = "T" + layout(drop, size, align)
        L.append(H + "[repr(C, align(%d))]" % align)
        L.append("pub struct %s(pub [u8; %d]);" % (n, size))
        L.append("impl One for %s { " % n + H + "[inline(never)] fn call(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.0); out.push(%d) } }" % (size & 0xff))
        if drop:
            L.append("impl Drop for %s { fn drop(&mut self) { unsafe { core::ptr::write_volatile(self.0.as_mut_ptr(), %d) } } }" % (n, size & 0xff))
        L.append(H + "[no_mangle] pub fn dyn_%s(x: &%s) -> &dyn One { x }" % (layout(drop, size, align), n))
    return NL.join(L) + NL


def build(directory):
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "--version"], check=True)
    subprocess.run(RUSTC + ["-o", str(d / "model.o"), str(HERE / "crate/src/lib.rs")], check=True)
    print("built model.o", digest((d / "model.o").read_bytes()))


def objects(directory):
    elf = ELFFile(io.BytesIO((Path(directory) / "model.o").read_bytes()))
    secs = list(elf.iter_sections())
    syms = list(elf.get_section_by_name(".symtab").iter_symbols())
    relsec = {s["sh_info"]: s for s in secs if s["sh_type"] == "SHT_RELA"}
    out, model = {}, bytearray()
    for i, s in enumerate(secs):
        if not s.name.startswith(".text.dyn_"):
            continue
        lay = s.name[len(".text.dyn_"):]
        named = set()
        for r in relsec[i].iter_relocations():
            sym = syms[r["r_info_sym"]]
            if isinstance(sym["st_shndx"], int) and secs[sym["st_shndx"]].name.startswith(".data.rel.ro"):
                named.add((sym["st_shndx"], sym["st_value"] + r["r_addend"] + 4))
        if len(named) != 1:
            raise ValueError("vtable reference of " + lay)
        (sh, off), = named
        if secs[sh]["sh_size"] != N or off != 0:
            raise ValueError("vtable section of " + lay)
        body = secs[sh].data()
        rel = sorted((dict(offset=r["r_offset"], kind=r["r_info_type"], symbol=syms[r["r_info_sym"]].name, addend=r["r_addend"])
                      for r in relsec[sh].iter_relocations()), key=lambda x: x["offset"])
        out[lay] = dict(section=secs[sh].name, source_offset=len(model), source_body_sha256=digest(body), model_relocations=rel)
        model += body
    (HERE / "model.bin").write_bytes(bytes(model))
    doc = dict(rustc=" ".join(RUSTC), crate_sha256=digest((HERE / "crate/src/lib.rs").read_bytes()),
               model_sha256=digest(bytes(model)), layouts=dict(sorted(out.items())))
    (HERE / "model.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + NL)
    print(len(out), "model vtables,", len(model), "B")


def verify():
    node = V.Node()
    m = json.loads((HERE / "model.json").read_text())
    model = (HERE / "model.bin").read_bytes()
    if digest(model) != m["model_sha256"] or digest((HERE / "crate/src/lib.rs").read_bytes()) != m["crate_sha256"]:
        raise ValueError("model digest")
    doc = json.loads((HERE / "candidates.json").read_text())
    kept = []
    for r in doc["records"]:
        va = int(r["address"], 16)
        target = node.read(va, N)
        s = shape(node, va)
        if digest(target) != r["target_body_sha256"] or not s or layout(s[0] is not None, s[1], s[2]) != r["layout"]:
            raise ValueError("target " + r["address"])
        if r["relocations"] != [dict(offset=k, width=8, kind=t, addend=a) for k, (t, a) in sorted(words(node, va).items())]:
            raise ValueError("relocation records " + r["address"])
        if r["state"] != "kept":
            continue
        if not (r["code_references"] and r["owners"] == [["abci", None]] and not r["covered_by"]
                and not r["inner_references"] and not r["next_word_relocated_unreferenced"]):
            raise ValueError("kept rule " + r["address"])
        lm = m["layouts"][r["layout"]]
        body = model[lm["source_offset"]:lm["source_offset"] + N]
        if [x["offset"] for x in lm["model_relocations"]] != [x["offset"] for x in r["relocations"]] or body != target:
            raise ValueError("model differs " + r["address"])
        kept.append(r)
    print(len(kept), "kept vtables raw-equal to the model vtable of their layout,", N * len(kept), "B; all",
          len(doc["records"]), "records match node 115")
    return doc, kept, m


def register():
    doc, kept, m = verify()
    out = []
    for i, r in enumerate(doc["records"]):
        if r["state"] != "kept":
            continue
        va = int(r["address"], 16)
        lm = m["layouts"][r["layout"]]
        out.append(dict(
            id="node115-abci-one-method-vtable-%x" % va, target="node115", component="abci",
            label="one-method trait-object vtable named by abci code (%s, size %d, align %d, method %s) (%#x)"
                  % ("drop_in_place" if r["layout"][0] == "d" else "drop none", r["item_size"], r["item_align"], r["method"][0], va),
            section=".data.rel.ro", address=va, size=N, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/model.bin", encoding="binary", offset=lm["source_offset"], length=N,
                        body_sha256=lm["source_body_sha256"]),
            source_kind="rustc 1.95.0 vtable of the stand-in type T%s in crate/src/lib.rs (layout model: drop presence, size and align only); relocation addends from #115 .rela.dyn" % r["layout"],
            boundary_basis="one 32-byte .data.rel.ro input section in the model; the #115 object has RELATIVE words only at the model relocation offsets, the method slot at an abci code window start",
            evidence=REL + "/candidates.json",
            relocations=dict(path=REL + "/candidates.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=out), separators=(",", ":"), sort_keys=True) + NL)
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("model.bin", "candidates.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    print("registered", len(out), "data windows", N * len(out), "B")


def main():
    p = argparse.ArgumentParser()
    g = p.add_mutually_exclusive_group()
    for f in ("--scan", "--verify", "--register"):
        g.add_argument(f, action="store_true")
    g.add_argument("--build", metavar="DIR")
    g.add_argument("--objects", metavar="DIR")
    a = p.parse_args()
    if a.scan:
        return scan()
    if a.build:
        return build(a.build)
    if a.objects:
        return objects(a.objects)
    if a.register:
        return register()
    verify()


if __name__ == "__main__":
    main()
