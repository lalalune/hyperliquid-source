"""Static pretty JSON entry serializers for RE-001, node #115."""
import argparse
import collections
import csv
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sys
import struct

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = 'node115-pretty-entries-'
# Reuse the MIT pair-sequence ELF reader, cargo build and individual operand checks.
spec = importlib.util.spec_from_file_location(
    'pair_probe', ROOT / 'research/work-items/RE-002-node115-json-l1map-pair-seq/compare.py')
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
pair.HERE = HERE
sha, require = pair.digest, pair.require
from byte_progress import compare

# end, caller, end, key LEA, call, key, candidate type
NZ = "core::num::nonzero::NonZero<u64>"
CASES = {
    0x4656720: (0x4656b97, 0x4484470, 0x44847a3, 0x4484566, 0x4484577, b"n", f"[{NZ}; 2]"),
    0x4656e30: (0x46572ec, 0x4490a70, 0x4490c3c, 0x4490b62, 0x4490b76, b"side_names", "[alloc::string::String; 2]"),
    0x465d680: (0x465d845, 0x38d01e0, 0x38d039d, 0x38d02e5, 0x38d02f6, b"U",
                "core::option::Option<l1map_pair_seq::l1_map::L1Map<l1map_pair_seq::Key, l1map_pair_seq::Wide>>"),
}
TWIN = f"({NZ}, {NZ})"
NEG = "(l1map_pair_seq::Nonce, l1map_pair_seq::Nonce)"
LITERALS = {0x7db8e6: b"internal error: entered unreachable code"}
pair.PANICS["core::panicking::panic"] = 0x1680e60


def build(out):
    require(not out.exists(), "clean build required")
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "probe/Cargo.toml")], check=True, env=env)
    return extract(out)


def extract(out):
    funcs, objects = {}, []
    for path in sorted(out.glob("release/deps/*.rcgu.o")):
        data = path.read_bytes()
        if data.startswith(b"\x7fELF"):
            obj = pair.Object(data)
            objects.append(obj)
            for nm, body, rels in obj.functions():
                funcs[nm] = (body, rels)
    dem = pair.demangle(set(funcs) | {r[3] for _, rels in funcs.values() for r in rels})
    selected = {}
    for ty in [c[-1] for c in CASES.values()] + [TWIN, NEG]:
        n, = [n for n in funcs if dem[n].endswith(
            f"PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, {ty}>")]
        selected[n] = ty
    need = set(selected) | {r[3] for n in selected for r in funcs[n][1] if r[3] in funcs}
    records, blob = [], bytearray()
    for n in sorted(need, key=lambda n: (dem[n], sha(funcs[n][0]))):
        body, rels = funcs[n]
        fields = []
        for q, k, d, s in rels:
            require(k in (2, 4, 9), "unsupported relocation")
            field = dict(offset=q, kind=k, width=4, addend=d, symbol=dem[s])
            if 'anon.' in s:
                field.update(symbol="anonymous constant")
                if n in selected:
                    for obj in objects:
                        loc = obj.location(s)
                        if loc:
                            require('serde_json-1.0.154/src/ser.rs' in loc[0], "source path")
                            field.update(symbol="Location", location=["serde_json-1.0.154/src/ser.rs", *loc[1:]])
                            break
            fields.append(field)
        records.append(dict(name=dem[n], candidate=selected.get(n), offset=len(blob), length=len(body),
                            sha256=sha(body), relocations=fields))
        blob.extend(body)
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    doc = dict(target_sha256=pair.SHA, rustc=version.splitlines(), bodies=records)
    return bytes(blob), (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()


def check_literals(build, records):
    # Verify the contents behind the anonymous PC32 references in the same objects.
    seen = set()
    for path in build.glob('release/deps/l1map_pair_seq*.rcgu.o'):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj = pair.Object(data)
        for name, body, rels in obj.functions():
            for row in records:
                if sha(body) != row['source_body_sha256']:
                    continue
                for ref in row['bindings']:
                    dest = int(ref['va'], 16)
                    if dest not in LITERALS:
                        continue
                    sym, = [s for q, k, d, s in rels if (q, k, d) == (ref['offset'], 2, -4)]
                    (section, v, n), = [(i, v, n) for s, _, i, v, n in obj.syms if s == sym and i]
                    at = obj.sh[section][4] + v
                    require(data[at:at+n] == LITERALS[dest], "object literal")
                    seen.add((row['start'], dest))
    require(seen == {(a, d) for a in CASES for d in LITERALS}, "missing literal")


def controls(source, target, start, fields, refs, expected):
    require(all(f["kind"] in (2, 4, 9) and f["width"] == 4 and f["addend"] == -4
                for f in fields), "field scope")
    require([int(r["va"], 16) for r in refs] == expected, "operand destinations")
    changed = bytearray(target)
    changed[0] ^= 1
    require(not compare(source, changed, fields)["relocation_qualified"], "entry mutation")
    for f, ref in zip(fields, refs, strict=True):
        q = f["offset"]
        changed = bytearray(target)
        changed[q] ^= 1
        require(compare(source, changed, fields)["relocation_qualified"], "mask control")
        require(start + q + 4 + struct.unpack_from("<i", changed, q)[0] != int(ref["va"], 16),
                "destination mutation")


def collect(t, local, body):
    base = ROOT / "research/work-items/RE-002-i3929-pair-store-json-seq"
    doc = json.loads((base / "census.json").read_bytes())
    a = 0x4619400
    row, = [r for r in doc["records"] if r["start"] == a]
    require(doc["target_sha256"] == pair.SHA and row["end"] == t.fde[a] == a+1835, "map FDE")
    source = (base / "bodies.bin").read_bytes()[row["source_offset"]:][:1835]
    target = t.read(a, 1835)
    require(sha(source) == row["source_body_sha256"] and "collect_seq" in row["source_symbol"], "prior map")
    score = compare(source, target, row["relocations"])
    require(score["relocation_qualified"], "external collector")
    negative = compare(body, target, pair.strip(local))
    require(len(negative["non_relocation_difference_offsets"]) == 14, "local collector mismatch")
    return dict(local=negative, independent=score, source=sha(source), symbol=row["source_symbol"])


def census(blob, meta):
    t = pair.Target()
    ledger = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        rows = list(csv.reader(f, delimiter="\t"))
    index, writers = collections.defaultdict(list), {}
    def code(c):
        return blob[c["offset"]:][:c["length"]]
    doc = json.loads(meta)
    require(doc["target_sha256"] == pair.SHA, "artifact")
    for c in doc["bodies"]:
        require(sha(code(c)) == c["sha256"], "body digest")
        index[c["name"]].append(c)
        if c["candidate"]:
            writers[c["candidate"]] = c
    records = []
    destinations = {
        "serialize_key": 0x4713ba0, "memcpy": 0x64df508, "do_reserve_and_handle": 0x43bd910,
        "format_escaped_str_contents": 0x46708b0, "itoa::private::Sealed": 0x4301950,
        "collect_seq": 0x4619400, "anonymous constant": 0x7db8e6,
        "panic_const_add_overflow": 0x64df520, "panic_const_sub_overflow": 0x64df848,
    }
    locations = {664: 0x6493ad0, 1979: 0x6493860, 1989: 0x6493890}
    for start, (end, caller, stop, lea, site, key, ty) in CASES.items():
        row, = [r for r in rows if r[0] == hex(start)]
        require(row[1:4] == [hex(end), str(end-start), ""] and not row[-1], "ledger")
        require(t.fde[start] == end and t.fde[caller] == stop and caller <= lea < site < stop, "FDE")
        op, call = t.read(lea, 7), t.read(site, 5)
        lit = lea + 7 + struct.unpack_from("<i", op, 3)[0]
        require(op[:3] == b"\x48\x8d\x35" and t.read(lit, len(key)) == key, "key reference")
        require(b"\xba" + struct.pack("<I", len(key)) in t.read(lea+7, site-lea-7), "key length")
        require(call[0] == 232 and site+5+struct.unpack_from("<i", call, 1)[0] == start, "call")
        target = t.read(start, end-start)
        w = writers[ty]
        require(w["length"] == len(target), "whole extent")
        fields = pair.strip(w)
        score = compare(code(w), target, fields)
        require(score["relocation_qualified"], "entry comparison")
        refs, bad = pair.bind(t, start, w, code, index, {})
        expected = []
        for ref, r in zip(refs, w["relocations"], strict=True):
            sym = ref["symbol"]
            if sym == "Location":
                dest = locations[r["location"][1]]
            elif sym == "core::panicking::panic":
                dest = 0x64df730
            else:
                dest, = [v for k,v in destinations.items() if k in sym]
            expected.append(dest)
            if dest == 0x4619400:
                local, = index[sym]
                helper = collect(t, local, code(local))
                ref["bound"] = "separate pair-store-json-seq object, local differs"
            if dest in LITERALS:
                require(t.read(dest, len(LITERALS[dest])) == LITERALS[dest], "panic literal")
                ref["bound"] = LITERALS[dest].decode()
        require(all(r["bound"] for r in bad), "unbound references")
        controls(code(w), target, start, fields, refs, expected)
        records.append(dict(start=start, end=end, caller=hex(caller), caller_end=hex(stop), site=hex(site),
                            context=t.read(lea, site+5-lea).hex(), key=key.decode(), key_va=hex(lit),
                            body=w["name"], source_offset=w["offset"], source_body_sha256=w["sha256"],
                            target_body_sha256=sha(target), comparison=score, relocations=fields, bindings=refs))
    array, twin, control = writers[CASES[0x4656720][-1]], writers[TWIN], writers[NEG]
    require(code(array) == code(twin) and array["relocations"] == twin["relocations"], "tuple ambiguity")
    negative = compare(code(control), t.read(0x4656720, 1143), pair.strip(control))
    require(len(negative["non_relocation_difference_offsets"]) == 47, "newtype control")
    return dict(work_item="RE-001", target_sha256=pair.SHA, records=records, collector=helper,
                other_type=twin["name"], newtype_control=negative)


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + '/census.json', REL + '/bodies.bin'
    rows = []
    for i, r in enumerate(records):
        addr = r['start']
        rows.append(dict(id=WINDOW_PREFIX + format(addr, 'x'), start=addr, end=r['end'],
                         component='foundation', dependency='vendored-crates', target='node115',
                         dependency_identity='vendored-crates:serde_core',
                         label="serde_core 1.0.229 serialize_entry, serde_json PrettyFormatter, field " +
                               r["key"],
                         source_kind='rustc 1.95.0 object, pretty entry probe',
                         boundary_basis='Complete .text FDE from .eh_frame',
                         target_body_sha256=r['target_body_sha256'], evidence=ev,
                         source=dict(path=src, encoding='binary', offset=r['source_offset'],
                                     length=r['end']-addr, body_sha256=r['source_body_sha256']),
                         relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={ev: census_sha, src: bodies_sha})


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--build', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    paths = [HERE / name for name in ('bodies.bin', 'bodies.json', 'census.json')]
    if args.build:
        blob, meta = build(args.build.resolve())
    else:
        require(not args.write, 'fresh build required')
        blob, meta = (p.read_bytes() for p in paths[:2])
    doc = census(blob, meta)
    if args.build:
        check_literals(args.build, doc["records"])
    for path, data in zip(paths, (blob, meta, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())):
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, str(path))
        print(sha(data), path.name)
    for r in doc['records']:
        print(hex(r['start']), {k: v for k, v in r['comparison'].items() if not isinstance(v, list)})
