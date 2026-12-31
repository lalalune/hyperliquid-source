"""Resolve #115 Serde visitors from Rust CGUs, independent slice searches and held-out callers."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
S = runpy.run_path(str(HERE.parent / "RE-008-alt-selector-tables/replay.py"))
M, V = S["M"], S["V"]
sha, check = M["sha"], M["check"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = str((HERE / "linked-comparison.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
FORMATS = {"b7cf6fe35a714b5f": "RMP fields", "408fd65de97b9dc1": "JSON fields",
           "fce1b3d210c0a350": "RMP variants", "db7b253fd44f018f": "JSON variants"}



def _restored(windows):
    """The registry windows with owners moved since this packet was built put back (RE-001 moved.py)."""
    import sys as _sys
    _sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
    from moved import restore
    return restore(windows)

def inputs():
    rows = {}
    for wave in ("thinlto", "wave2", "wave3"):
        packet = HERE.parent / f"RE-001-node115-first-party-serde-{wave}-census"
        bodies = (packet / "bodies.bin").read_bytes()
        for r in json.loads((packet / "census.json").read_bytes())["records"]:
            a, pos = r["start"], r["source_offset"]
            code = bodies[pos:pos+r["bytes"]]
            check(a not in rows and sha(code) == r["source_body_sha256"], "census input")
            rows[a] = (r, code)
    return rows


def extract(data, needed):
    # Some wave 3 CGUs exceed SHN_LORESERVE. Read the extended section count
    # and symbol section indices when the ELF escape values are present.
    off, = struct.unpack_from("<Q", data, 40)
    count, = struct.unpack_from("<H", data, 60)
    if not count:
        count, = struct.unpack_from("<Q", data, off+32)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, off+64*i) for i in range(count)]
    syms, = [s for s in sections if s[1] == 2]
    strings = sections[syms[6]][4]
    ext = next((s[4] for s in sections if s[1] == 18), None)
    relas = {s[7]:s for s in sections if s[1] == 4}

    def symbol(i):
        pos, kind, _, idx, value, size = struct.unpack_from("<IBBHQQ", data, syms[4]+24*i)
        if idx == 0xffff:
            idx, = struct.unpack_from("<I", data, ext+4*i)
        name = data[strings+pos:data.index(b"\0", strings+pos)].decode()
        return name, kind & 15, idx, value, size

    def relocations(idx):
        s = relas[idx]
        return sorted(struct.iter_unpack("<QQq", data[s[4]:s[4]+s[5]]))

    for i in range(syms[5]//24):
        name, kind, idx, value, size = symbol(i)
        if kind != 2 or not size or value or "__FieldVisitor" not in name:
            continue
        s = sections[idx]
        body = data[s[4]:s[4]+size]
        digest = sha(body)
        if digest not in needed or s[5] != size:
            continue
        reloc = relocations(idx)
        arms, calls = [], []
        for pos, info, add in reloc:
            dest, _, sec, base, _ = symbol(info >> 32)
            if info & 0xffffffff in (4, 9):
                calls.append(dest)
            elif sec in relas and len(reloc) == 7 and pos == reloc[0][0]:
                check(base + add + 4 == 0, "table offset")
                for at, ref, delta in relocations(sec):
                    _, _, target, bb, _ = symbol(ref >> 32)
                    arm = bb + delta - at
                    check(at == len(arms)*4 and ref & 0xffffffff == 2 and target == idx
                          and 0 <= arm < size, "switch arm")
                    arms.append(arm)
                check(len(arms)*4 == sections[sec][5], "table extent")
        yield digest, name, calls, arms, [(o, r & 0xffffffff, a) for o,r,a in reloc]


def compiler_metadata(deps, rows):
    needed = {r["source_body_sha256"] for r, _ in rows.values()}
    index = defaultdict(list)
    for crate in ("hl_node115_serde_census", "hl_node115_serde_w3_census"):
        for path in sorted(deps.glob(f"{crate}-*.{crate}.*-cgu.*.rcgu.o")):
            for digest, name, calls, arms, rels in extract(path.read_bytes(), needed):
                index[digest, name.split("17h")[0]].append((calls, arms, rels))
    out = {}
    for r, _ in rows.values():
        calls, arms, rels = only(index[r["source_body_sha256"], r["symbol"].split("17h")[0]])
        check(rels == [(j["offset"], j["kind"], j["addend"]) for j in r["relocations"]], "CGU fields")
        out[r["symbol"]] = dict(sha256=r["source_body_sha256"], calls=calls, arms=arms)
    return out


def only(values):
    value, = values
    return value


def runtime(target, rows):
    votes = []
    for a in (0x23bc9c0, 0x23c1690):
        r, code = rows[a]
        native = target.read(a, len(code))
        check(r["component"] in ("action-wire", "orderbook") and sha(native) == r["target_body_sha256"]
              and target.fde_extent(a) == (a, r["end"])
              and M["compare"](code, native, r["relocations"])["relocation_qualified"], "runtime witness")
        offsets = [r["relocations"][i]["offset"] for i in (0, 3, 4, 5)]
        votes.append([a+o+4+struct.unpack_from("<i", native, o)[0] for o in offsets])
    check(votes[0] == votes[1], "runtime disagreement")
    lossy, free, again, unwind = votes[0]
    check(free == again and lossy in target.relative and free in target.relative, "runtime slots")
    for addr in (target.relative[lossy], target.relative[free]):
        target.fde_extent(addr)
    return votes[0]


def slices(target, keys):
    result = S["tables"](target, keys)
    for names, options in result.items():
        if names == (b"Reth115",):
            # One extra copy sits with GossipPriorityGasAuction and LegMap.
            def adjacent(p):
                literal = target.relative[p]
                return target.read(literal+7, 3) in (b"gas", b"var")
            options[:] = [p for p in options if adjacent(p)]
        check(len(options) == (4 if names == (b"signatureChainId", b"hyperliquidChain", b"wei", b"nonce")
                               else 3), "slice copies")
    return result


def plan(target, rows, meta, slots, peers):
    switches, specs = {}, {}
    for a, (r, code) in rows.items():
        item = meta[r["symbol"]]
        check(item["sha256"] == sha(code), "CGU digest")
        calls = item["calls"]
        rels = r["relocations"]
        if len(rels) == 7:
            check(item["arms"], "missing switch")
            switches[a] = [(rels[0]["offset"], "switch", item["arms"])]
        else:
            check(not item["arms"], "unexpected switch")
        if r["method"] == "visit_bytes":
            check(calls[0].endswith("15from_utf8_lossy") and
                  calls[2:] == ["_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"], "byte helpers")
            error = calls[1]
            kinds = [9, 2, 4, 9, 9, 4]
        else:
            error, = calls
            kinds = [2, 4]
        family = FORMATS[error[-17:-1]]
        check(("unknown_field" in error) == family.endswith("fields") == (r["family_kind"] == "struct"),
              "error specialization")
        check([j["kind"] for j in rels] == [2]*(a in switches)+kinds, "relocation order")
        specs[a] = (tuple(k.encode() for k in r["strings"]), family)
    tables = slices(target, {keys for keys, _ in specs.values()})
    plans = M["resolve"](target, switches)
    for a, (keys, family) in specs.items():
        r, code = rows[a]
        region = (a >= 0x2f00000) + (a >= 0x47d0000)
        call = peers[family][region][0]["destination"]
        copies = sorted(b for b, spec in specs.items() if spec == (keys, family))
        index = copies.index(a) if len(tables[keys]) == len(copies) == 4 else region
        table = tables[keys][index]
        dests = [table, call] if r["method"] == "visit_str" else [slots[0], table, call, *slots[1:]]
        for j, dest in zip(r["relocations"][int(a in switches):], dests, strict=True):
            o = j["offset"]
            check(j["width"] == 4 and j["addend"] == -4 and code[o:o+4] == bytes(4), "operand")
            plans[a].append(dict(offset=o, destination=dest, kind={2:"slice", 4:"call", 9:"GOT"}[j["kind"]]))
    return plans


def replay(write=False, deps=None):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    census = inputs()
    rows = {a: pair for a, pair in census.items() if pair[0]["component"] in S["SCOPE"]}
    metadata = HERE / "compiler.json"
    if deps:
        rebuilt = compiler_metadata(deps, rows)
        if write:
            metadata.write_text(json.dumps(rebuilt, sort_keys=True, indent=1)+"\n")
        check(rebuilt == json.loads(metadata.read_bytes()), "CGU drift")
    meta = json.loads(metadata.read_bytes())
    original = json.loads((S["PREV"] / "census.json").read_bytes())["records"]
    peers = S["peers"](target, {r["start"]: r for r in original})
    slots = runtime(target, census)
    plans = plan(target, rows, meta, slots, peers)
    registry = json.loads(M["REGISTRY"].read_bytes()) if write else V["byte_progress"].load_registry(ROOT)
    windows = registry["windows"] if write else _restored(registry["windows"])
    indices = {r["start"]: i for i, r in enumerate(windows)}
    linked, results = bytearray(), []
    counts, fields = Counter(), Counter()
    gain = 0
    for a, (r, code) in sorted(rows.items()):
        index = indices[a]
        current = windows[index]
        while current["evidence"] != REPORT and "prior_candidate" in current:
            current = current["prior_candidate"]
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        check(old["source"]["body_sha256"] == sha(code) and old["component"] == r["component"], "registry")
        check(target.fde_extent(a) == (a, old["end"]) == (a, r["end"]), "extent")
        body = bytearray(code)
        check([f["offset"] for f in plans[a]] == [j["offset"] for j in r["relocations"]], "coverage")
        for f in plans[a]:
            o = f["offset"]
            struct.pack_into("<i", body, o, f["destination"]-a-o-4)
            fields[f["kind"]] += 1
        native = target.read(a, len(body))
        check(sha(native) == old["target_body_sha256"] == r["target_body_sha256"], "native")
        check(body == native, f"placement {a:#x}")
        for pos in [0] + [f["offset"] for f in plans[a]]:
            mutant = body.copy()
            mutant[pos] ^= 8
            check(mutant != native, "mutation")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        new = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=None)
        if write:
            check(windows[index] == current, "cannot overwrite newer candidate")
            windows[index] = new
        else:
            check(current == new, "registration drift")
        diff = [i for i, (x, y) in enumerate(zip(code, native)) if x != y]
        results.append(dict(id=old["id"], start=a, end=r["end"], fields=plans[a],
                            before_differences=diff, source=source))
        counts[r["component"]] += 1
        gain += len(diff)
        linked.extend(body)
    stats = dict(components=dict(counts), bytes=len(linked), gain=gain, fields=dict(fields))
    report = dict(target_sha256=DIGEST, stats=stats, runtime=slots, peers=peers, records=results)
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        M["REGISTRY"].write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST)
    print(json.dumps(stats, sort_keys=True), "all operand and opcode mutations rejected")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--deps", type=Path)
    args = parser.parse_args()
    replay(args.write, args.deps)
