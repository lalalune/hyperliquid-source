"""Link the growth function at the third edge of the ReadSite entry."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
Y = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-tcp-keys-link/rebuild.py"))
U, Q, J, S, T, F, digest, fields, read, require = (
    Y[k] for k in ("U", "Q", "J", "S", "T", "F", "digest", "fields", "read", "require")
)
ADMISSION = "RE-012-node115-ip-admission"
STAMPS = {"Cargo.lock": "47488c34309e653cd0d0c75ec07e49dca034a8c5daf38eb1869b002fbda3994c",
          "Cargo.toml": "4a07d5525956593c86f5a6c6c0ae839510519df468dbb5116b16bcc3153ebf89",
          "src/main.rs": "45ddffd65c910f28aa1540bdcff1156626fe491f8d0acf9ceb82646357c48726"}
ENTRY = "bda95e78147860d5a8a1b693a68245fb49b3f1f413843425f42237bc27f5b713"
TCP = "c8c6acc5c47137318b548b161d961d85ceb9f69b7e4b7fef96beeceb8062df93"
MEMBER = "79cb7d6c7fa5c2f117636ab2b81a9b698537a70e31d7e24a6b57f74653a9b1c0"


def peer(p, packet, checksum, selected):
    directory = PACKET.parent / ("RE-002-node115-hashbrown-" + packet + "-link")
    data = (directory / "linked-comparison.json").read_bytes()
    blob = (directory / "linked-code.bin").read_bytes()
    require(digest(data) == checksum and json.loads(data)["target_sha256"] == S["TARGET"], "peer archive")
    result = {}
    for row in json.loads(data)["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        if not selected(v, row):
            continue
        n, off = row["length"], row["offset"]
        code = blob[off:off+n]
        require(v not in p.rows and p.frames[v] == v+n and read(p.text, v, n) == code and
                digest(code) == row["linked_sha256"], "outside complete body")
        for f in row["fields"]:
            j = f["offset"]
            require(struct.unpack_from("<i", code, j)[0] == f["destination"]-v-j+f["addend"], "peer binding")
        result[v] = row
    return result


def section(p, obj, t):
    sec = obj.get_section(t["st_shndx"])
    raw, refs = sec.data(), fields(obj, t)
    require(t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and len(raw) == t["st_size"] and
            all(k in (2, 4, 9) and raw[j:j+4] == bytes(4) for j, k, a, s in refs), "whole compiler member")
    hits = J["compatible"](p, raw, [(j, k, a, 4) for j, k, a, s in refs])
    return (obj, t, raw, refs), hits


def register(p, v, group, facts, identifier=None, dependency="rust-std"):
    obj, t, raw, refs = group
    n, key = len(raw), digest(raw)
    native = read(p.text, v, n)
    overlaps = [row for q, row in p.reg.items() if q < v+n and v < row["end"]]
    if identifier:
        require(not overlaps and all(r["id"] != identifier for r in p.reg.values()), "unclaimed range")
        row = dict(id=identifier, target_body_sha256=digest(native), start=v, end=v+n, dependency=dependency)
    else:
        row, = overlaps
        require(row["start"] == v and row["end"] == v+n and row["target_body_sha256"] == digest(native),
                "same complete FDE")
    require(p.frames[v] == v+n and all(q >= v+n or r["end"] <= v for q, r in p.rows.items()), "FDE interval")
    count = sum(x == y for x, y in zip(raw, native, strict=True))
    p.rows[v] = dict(row, source=dict(body_sha256=key), alternate_id=row["id"], original_equal=count)
    facts["sources"][v] = dict(name=t.name, member=obj.filename, length=n, before=count, sha256=key)


def finish(p, compiled, predicted, facts, controls):
    source = bytearray()
    for v in sorted(p.rows):
        facts["sources"][v]["offset"] = len(source)
        source.extend(compiled[facts["sources"][v]["sha256"]][2])
    result = Y["finish"](p, compiled, predicted, facts, controls)
    result["compiler-code.bin"] = bytes(source)
    return result


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    p.alloc_error = U["anchor"](p, "alloc::alloc::handle_alloc_error")
    require(all(digest((args.prior / ADMISSION / f).read_bytes()) == sha for f, sha in STAMPS.items()), "input")
    Y["objects"](p, args.build, "ip_admission", "ip_admission-30c6e0766ca4fe7e")
    name = "_ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$14reserve_rehash17h403b9920fcd5e131E"
    obj, t = p.symbols[name]
    require(digest((args.build / obj.filename).read_bytes()) == MEMBER, "source CGU")
    group, hits = section(p, obj, t)
    v, = hits
    require(v == 0x47642d0 and len(group[2]) == 1731, "unique growth specialization")
    register(p, v, group, facts, identifier=f"node115-rwlock-growth-{v:x}")
    U["outside"](p)
    entry, = peer(p, "rwlock-entry", ENTRY, lambda q, r: r["length"] == 536).values()
    refs = {f["role"]: f["destination"] for f in entry["fields"]}
    h, slot = refs["callee"], refs["GOT"]
    require(p.got[slot] == v and slot == p.slot_for(v) and p.frames[h]-h == 770 and
            digest(read(p.text, h, 770)) == p.reg[h]["source"]["body_sha256"], "ReadSite caller")
    reserves = peer(p, "tcp-keys", TCP, lambda q, r: "reserve_rehash" in r["symbol"])
    common = set.intersection(*({f["destination"] for f in r["fields"] if f["role"] == "callee"}
                                for r in reserves.values()))
    require(len(reserves) == 2 and len(common) == 3, "two adjacent growth methods")
    anon = Y["anchors"](p)
    facts.update(inputs=STAMPS, member_sha256=MEMBER, anonymous=anon, entry=ENTRY, tcp=TCP,
                 growth_slot=slot, hash=h, common=sorted(common))
    controls, links = set(), []
    for ref in group[3]:
        j, k, a, s = ref
        if "hash_one" in s.name:
            x, y = p.resolve(obj, s)
            data = x.get_section(y["st_shndx"]).data()
            require(len(data) == 391 and not J["compatible"](p, data, [(q, b, c, 4) for q, b, c, _ in fields(x, y)]),
                    "different key specialization")
            target, role, support = h, "hash", dict(compiler=digest(data), length=len(data), caller=entry["id"])
            choices = common
        else:
            choices, role, support = Y["options"](p, obj, ref, anon)
            target, = (sorted(common.intersection(choices)) if len(choices) > 1 else choices)
        f = F["field"](ref, role, target, support)
        if len(choices) > 1:
            f["basis"] = "outside"
        controls.update((v, j, q) for q in choices if q != target)
        links.append(f)
    require(sum(f["role"] == "hash" for f in links) == 2 and len(links) == 17, "complete growth edges")
    return finish(p, {digest(group[2]): group}, {v: (links, [])}, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
