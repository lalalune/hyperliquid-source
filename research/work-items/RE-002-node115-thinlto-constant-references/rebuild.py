"""Link #115 ThinLTO data and local references from disjoint evidence."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-002-node115-thinlto-external-slots-link"
E = runpy.run_path(str(PREV / "rebuild.py"))
require, digest, encode, V, TARGET = (E[k] for k in ("require", "digest", "encode", "V", "TARGET"))
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

BASE = "28ff468840fd63e7676a52c7ddf06558bda382e928eee09220c11b2cb5d0b0e9"
# Independent task binding and JSON value writer work.
RESERVED = {0x2cd1260, 0x2cd1b60, 0x2cd21b0, 0x2cd2b80, 0x2cd2f00, 0x2cd3090,
            0x2cd3710, 0x2532490, 0x25ad070, 0x25bf910}


class Image:
    def __init__(self):
        node = (ROOT / V["TARGET"]).read_bytes()
        require(digest(node) == TARGET, "node 115")
        self.frames = {}
        self.sizes = defaultdict(list)
        for frame in fde_extents(node)[1]:
            if frame["section"] == ".text":
                a, b = frame["start"], frame["end"]
                self.frames[a] = b
                self.sizes[b-a].append(a)
        sec = {r["name"]: r for r in sections(node)}

        def part(name):
            s = sec[name]
            return node[s["offset"]:s["offset"] + s["size"]]

        self.node = node
        self.shift = sec[".text"]["offset"] - sec[".text"]["address"]
        self.ro = part(".rodata")
        self.rova = sec[".rodata"]["address"]
        data = part(".data.rel.ro")
        base = sec[".data.rel.ro"]["address"]
        got = sec[".got"]["address"]
        self.descriptors, self.slots = defaultdict(list), defaultdict(list)
        for site, info, addr in struct.iter_unpack("<QQq", part(".rela.dyn")):
            if info != 8:
                continue
            if got <= site < got + sec[".got"]["size"]:
                self.slots[addr].append(site)
            if self.rova <= addr < self.rova + len(self.ro) and base <= site <= base + len(data) - 24:
                self.descriptors[data[site-base+8:site-base+24]].append((site, addr-self.rova))
        self.literals = {}

    def text(self, w):
        a, b = w["start"], w["end"]
        require(self.frames[a] == b, "FDE extent")
        code = self.node[a+self.shift:b+self.shift]
        require(digest(code) == w["target_body_sha256"], "comparison body")
        return code

    def literal(self, obj, sym):
        j, pos, size = (sym[k] for k in ("shndx", "value", "size"))
        name, raw, refs = obj.secname[j], obj.section(j), obj.rel.get(j, [])
        if name.startswith(".rodata") and not refs:
            if not size:
                if name.startswith(".rodata.cst") and name[11:].isdigit():
                    size = int(name[11:])
                elif name == ".rodata.str1.1":
                    size = raw.find(b"\0", pos) - pos + 1
                else:
                    size = len(raw) - pos
            if not 8 <= size <= 2048 or pos + size > len(raw):
                return
            key = raw[pos:pos+size]
            if key not in self.literals:
                at = self.ro.find(key)
                unique = at >= 0 and self.ro.find(key, at+1) < 0
                self.literals[key] = self.rova + at if unique else None
            addr = self.literals[key]
            if addr is not None:
                return dict(basis="literal", va=addr, length=size, sha256=digest(key))
        elif name.startswith(".data.rel.ro.") and len(raw) == 24 and len(refs) == 1 and not pos:
            at, kind, index, addend = refs[0]
            other = obj.syms[index]
            if (at, kind) != (0, 1) or not obj.secname[other["shndx"]].startswith(".rodata"):
                return
            size, = struct.unpack_from("<Q", raw, 8)
            p = other["value"] + addend
            key = obj.section(other["shndx"])[p:p+size]
            if not 8 <= size == len(key) <= 1024 or p < 0:
                return
            options = [(site, va) for site, va in self.descriptors[raw[8:]]
                       if self.ro.startswith(key, va)]
            if len(options) == 1:
                addr, va = options[0]
                return dict(basis="descriptor", va=addr, data=self.rova+va,
                            length=size, sha256=digest(key), suffix=raw[8:].hex())

    def helper(self, obj, section, kind, measured):
        raw = obj.section(section)
        n = len(raw)
        fields = obj.rel.get(section, [])
        if not 15 <= n <= 65536 or n - len(fields)*4 < 12:
            return
        spans, last = [], 0
        for off, k, _, _ in fields:
            if k not in (2, 4, 9) or off < last or raw[off:off+4] != bytes(4):
                return
            if off > last:
                spans.append((last, raw[last:off]))
            last = off + 4
        if last < n:
            spans.append((last, raw[last:]))
        spans.sort(key=lambda pair: -len(pair[1]))
        at, pin = spans[0]
        options = [a for a in self.sizes[n] if self.node.startswith(pin, a+self.shift+at)
                   and all(self.node.startswith(b, a+self.shift+i) for i, b in spans[1:])]
        if len(options) != 1 or options[0] in measured:
            return
        dest = address = options[0]
        if kind == 9:
            if len(self.slots[dest]) != 1:
                return
            address, = self.slots[dest]
        return dict(basis="helper", va=address, start=dest, length=n, sha256=digest(raw),
                    masked=[x[0] for x in fields])


def load_inputs(registry, initial):
    raw = registry.read_bytes()
    require(digest(raw) == BASE, "placement registry")
    db = json.loads(raw)
    windows = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
    rows, blob, *_ = E["corpus"](initial)

    def pinned(name):
        p = PREV / name
        data = p.read_bytes()
        require(digest(data) == db["evidence_sha256"][str(p.relative_to(ROOT))], name)
        return data

    candidates = {}
    report = json.loads(pinned("linked-comparison.json"))
    image = pinned("linked-code.bin")
    for record in report["records"]:
        i, va = record["record"], record["start"]
        w = windows[va]
        if va in RESERVED or not record["relocations"] or w["source"]["body_sha256"] == w["target_body_sha256"]:
            continue
        require(record["id"] == w["id"] and w["source"]["body_sha256"] == record["source_body_sha256"]
                and w["evidence"] == str((PREV / "linked-comparison.json").relative_to(ROOT)), "input revision")
        offset = record["source_offset"]
        code = image[offset:offset+record["end"]-va]
        require(digest(code) == record["source_body_sha256"], "partial body")
        candidates[i] = (record, code)
    objects = json.loads(pinned("external-symbols.json"))
    return rows, blob, objects, windows, candidates


def source(w):
    ref = w["source"]
    with (ROOT / ref["path"]).open("rb") as f:
        f.seek(ref["offset"])
        code = f.read(w["end"] - w["start"])
    require(digest(code) == ref["body_sha256"], "peer source")
    return code


def collect(root, target, rows, blob, objects, windows, candidates):
    measured = {rows[i]["start"] for i in candidates}
    support = defaultdict(lambda: defaultdict(list))
    requests, plan = [], defaultdict(list)
    seen = set()
    for info in objects:
        path = info["object"]
        data = (root / path).read_bytes()
        require(digest(data) == info["sha256"], "compiler object")
        obj = V["Obj"]("thin", path, data)
        for member in info["members"]:
            i, j = member["record"], member["section"]
            r = rows[i]
            a = r["start"]
            w = windows[a]
            require(i not in seen and r["cgu"] == path and r["end"] == w["end"]
                    and obj.section(j) == E["original"](r, blob), "complete section")
            seen.add(i)
            if i in candidates:
                active = {f["offset"] for f in candidates[i][0]["relocations"]}
            elif w["source"]["body_sha256"] == w["target_body_sha256"]:
                peer = source(w)
                require(peer == target.text(w), "disjoint reference")
            else:
                continue
            for off, k, ix, addend in obj.rel.get(j, []):
                if k not in (2, 9):
                    continue
                sym = obj.syms[ix]
                name, section = sym["name"], sym["shndx"]
                anon = not section and k == 2 and name.startswith("anon.") and ".llvm." in name
                if i not in candidates:
                    if anon:
                        address = struct.unpack_from("<i", peer, off)[0] + a + off - addend
                        support[name][address].append([i, off, addend])
                    continue
                if off not in active:
                    continue
                ref = dict(offset=off, kind=k, addend=addend, section=section, symbol=ix)
                if anon:
                    requests.append((i, name, ref))
                    continue
                if not obj.defined(ix):
                    continue
                if section in obj.func_of and sym["value"] == 0:
                    proof = target.helper(obj, section, k, measured)
                elif k == 2:
                    proof = target.literal(obj, sym)
                else:
                    proof = None
                if proof:
                    plan[i].append(dict(ref, **proof))
    require(len(seen) == len(rows), "section coverage")
    peers = {}
    for i, name, field in requests:
        if len(support[name]) != 1:
            continue
        (va, refs), = support[name].items()
        if len({record for record, _, _ in refs}) < 2:
            continue
        peers[name] = refs
        plan[i].append(dict(field, name=name, va=va, basis="anonymous"))
    return plan, peers

def generate(args):
    target = Image()
    rows, blob, objects, windows, candidates = load_inputs(args.registry, args.initial)
    plan, peers = collect(args.objects, target, rows, blob, objects, windows, candidates)
    image, result, counts, basis = bytearray(), [], Counter(), Counter()
    for i, (r, prior) in candidates.items():
        if not plan.get(i):
            continue
        a = r["start"]
        placed = sorted(plan[i], key=lambda item: item["offset"])
        active = {f["offset"]: f for f in r["relocations"]}
        code = bytearray(prior)
        for item in placed:
            off = item["offset"]
            old = active.pop(off)
            require((old["kind"], old["width"], old["addend"]) ==
                    (item["kind"], 4, item["addend"]) and code[off:off+4] == bytes(4), "unlinked field")
            struct.pack_into("<i", code, off, item["va"] + item["addend"] - a - off)
            basis[item["basis"]] += 1
        remaining = list(active.values())
        native = target.text(windows[a])
        after = V["compare"](code, native, remaining)
        require(after["relocation_qualified"] and after["raw_equal"] == (not remaining), "placement")
        before = r["after"]
        require(before == sum(x == y for x, y in zip(prior, native, strict=True)), "prior agreement")
        require(after["raw_equal_bytes"] > before, "no improvement")
        corrupt = bytearray(code)
        for field in placed:
            off = field["offset"]
            require(code[off:off+4] == native[off:off+4], "field mismatch")
            corrupt[off] ^= 1
        require(not V["compare"](corrupt, native, remaining)["relocation_qualified"], "retained mask")
        counts.update(functions=1, bytes=len(code), placed=len(placed), unresolved=len(remaining),
                      exact=int(not remaining), exact_bytes=0 if remaining else len(code),
                      before=before, after=after["raw_equal_bytes"])
        result.append(dict(id=r["id"], start=a, end=r["end"], source_body_sha256=digest(code),
                           target_body_sha256=digest(native), source_offset=len(image), record=i,
                           wave=r["wave"], index=r["index"], prior_sha256=digest(prior),
                           before=before, after=after["raw_equal_bytes"], fields=placed,
                           relocations=remaining))
        image.extend(code)
    report = dict(target_sha256=TARGET, base_registry_sha256=BASE, records=result, summary=counts,
                  by_basis=basis, peers=peers, candidates=len(candidates), excluded=sorted(RESERVED))
    return {"linked-comparison.json": encode(report), "linked-code.bin": bytes(image)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--registry", type=Path, required=True)
    ap.add_argument("--initial", type=Path, required=True)
    ap.add_argument("--objects", type=Path, required=True)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    files = generate(args)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        if args.output:
            (args.output / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
    report = json.loads(files["linked-comparison.json"])
    print("Eligible inputs", report["candidates"], "anonymous symbols", len(report["peers"]))
    print(report["by_basis"])
    print(report["summary"])


if __name__ == "__main__":
    main()
