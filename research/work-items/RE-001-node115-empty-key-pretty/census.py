"""Static empty-key map pretty serializers for RE-001, node #115."""
import argparse
import collections
import csv
import importlib.util
import json
from pathlib import Path
import sys
import struct

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
WINDOW_PREFIX = 'node115-empty-key-pretty-'
# Reuse the MIT pair-sequence ELF reader, cargo build and individual operand checks.
spec = importlib.util.spec_from_file_location(
    'pair_probe', ROOT / 'research/work-items/RE-002-node115-json-l1map-pair-seq/compare.py')
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
pair.HERE = HERE
sha, require = pair.digest, pair.require
from byte_progress import compare


START = 0x45f6db0
# End, entry serializer, entry end, call site, tree step, node fields.
CASES = {
    START: (0x45f70d0, 0x464bb50, 0x464bcaa, 0x464bc5b, 0x37cd3f0, [140, 142]),
    0x46169b0: (0x4616ca1, 0x4650460, 0x46505a6, 0x4650557, 0x37c9b00, [8, 10]),
}
LITERALS = {0x7de6b3: b'\n', 0x7de6b4: b',\n', 0x7d9e5d: b'['}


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


def caller_context(t):
    def relative(site, opcode, dest):
        b = t.read(site, len(opcode) + 4)
        require(b.startswith(opcode) and site + len(b) + struct.unpack_from('<i', b, len(opcode))[0]
                == dest, "caller or data edge")
        return b.hex()

    rows = []
    for start, outer, tree_call in [(START, 0x367afe0, 0x37cd516),
                                    (0x46169b0, 0x367a7b0, 0x37c9bfe)]:
        _, entry, _, _, tree, _ = CASES[start]
        require(t.fde[outer] == outer + 573 and tree <= tree_call < t.fde[tree]-4, "outer and tree")
        keys = []
        for delta, va, key in [(0x54, 0x79d31d, b'vks'), (0x82, 0x79d320, b'hvs')]:
            site = outer + delta
            lea = relative(site, b'\x48\x8d\x35', va)
            require(t.read(site+10, 5) == bytes.fromhex("ba03000000") and
                    t.read(va, 3) == key, "field and length")
            keys.append(dict(site=hex(site), lea=lea, va=hex(va), field=key.decode()))
        rows.append(dict(writer=hex(start), outer=hex(outer), keys=keys,
                         entry_call=relative(outer+0x94, b'\xe8', entry),
                         tree=hex(tree), panic_site=hex(tree_call),
                         panic_call=relative(tree_call, b'\xe8', 0x34affe0)))
    text = b"attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`"
    require(t.fde[0x34affe0] == 0x34afff3 and t.read(0x797d20, 71) == text and
            t.read(0x34affe8, 5) == bytes.fromhex("be47000000"), "panic text")
    return dict(paths=rows, panic_text=text.decode(), panic_va=hex(0x797d20),
                panic_lea=relative(0x34affe1, b'\x48\x8d\x3d', 0x797d20))


def census(blob, meta):
    t = pair.Target()
    ledger = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        rows = list(csv.reader(f, delimiter="\t"))
    index = collections.defaultdict(list)

    def code(c):
        return blob[c["offset"]:][:c["length"]]

    writers = {}
    for c in json.loads(meta)["bodies"]:
        require(sha(code(c)) == c["sha256"], "body digest")
        index[c["name"]].append(c)
        if c["writer"]:
            require(c["length"] not in writers, "ambiguous writer")
            writers[c["length"]] = c
    require(set(writers) == {753, 800, 892}, "probe extents")
    require("Iter<[u32; 3], l1map_pair_seq::Void>" in writers[892]["name"], "reversed pair control")
    records = []
    for start, (end, caller, limit, site, tree, offsets) in CASES.items():
        n = end - start
        row, = [r for r in rows if r[0] == hex(start)]
        require(row[1:4] == [hex(end), str(n), ""] and not row[-1], "ledger")
        require(t.fde[start] == end and t.fde[caller] == limit and caller <= site < limit-4, "FDE")
        call = t.read(site, 5)
        require(call[0] == 0xe8 and site+5+struct.unpack_from("<i", call, 1)[0] == start, "caller")
        target = t.read(start, n)
        require(target[-2:] == b'\x0f\x0b', "terminal trap")
        c = writers[n]
        require("Iter<l1map_pair_seq::Void," in c["name"], "key type")
        fields = pair.strip(c)
        score = compare(code(c), target, fields)
        require(score["relocation_qualified"] and score["relocation_bytes"] == 64, "full body")
        refs, bad = pair.bind(t, start, c, code, index, {})
        expected = [tree, tree, 0x43bd910, 0x43bd910, 0x43bd910, 0x7de6b3, 0x3d984d0,
                    0x7de6b4, 0x3d984d0, 0x6493860, 0x64df520, 0x64df508, 0x43bd910,
                    0x7d9e5d, 0x3d984d0, 0x46f4260]
        controls(code(c), target, start, fields, refs, expected)
        require(len(bad) == 5, "tree and literal reference count")
        for ref in bad:
            va = int(ref["va"], 16)
            if va in LITERALS:
                value = LITERALS[va]
                require(ref["symbol"] == "anonymous constant" and t.read(va, len(value)) == value,
                        "target literal")
                ref["bound"] = dict(literal_hex=value.hex())
            else:
                require(va == tree and "btree::map::Iter" in ref["symbol"], "tree step")
                helper, = index[ref["symbol"]]
                size = t.fde[va] - va
                require(pair.node_offsets(code(helper)) == offsets ==
                        pair.node_offsets(t.read(va, size)), "B-tree layout")
                require(size != helper["length"], "tree extent mismatch")
                ref["bound"] = dict(node_offsets=offsets, source_length=helper["length"],
                                    target_length=size, extent_match=False)
        records.append(dict(start=start, end=end, caller=hex(caller), site=hex(site),
                            call_hex=call.hex(), body=c["name"], source_offset=c["offset"],
                            source_body_sha256=c["sha256"], target_body_sha256=sha(target),
                            comparison=score, relocations=fields, bindings=refs))
    return dict(work_item="RE-001", target_sha256=pair.SHA, records=records,
                context=caller_context(t), reversed_pair_length=writers[892]["length"])


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + '/census.json', REL + '/bodies.bin'
    rows = []
    for i, r in enumerate(records):
        addr = r['start']
        # Retain independent evidence for copies already on main.
        if addr not in CASES:
            raise ValueError('unknown record start')
        if addr in {0x45f6db0}:
            continue
        rows.append(dict(id=WINDOW_PREFIX + format(addr, 'x'), start=addr, end=r['end'],
                         component='foundation', dependency='vendored-crates', target='node115',
                         dependency_identity='vendored-crates:serde_core',
                         label="serde_core 1.0.229 collect_seq, serde_json PrettyFormatter, " +
                               ("empty-key pair, stride 12" if addr == START else "empty-key pair, stride 0"),
                         source_kind='rustc 1.95.0 object, empty-key probe',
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
        blob, meta = pair.build(args.build.resolve())
    else:
        require(not args.write, 'fresh build required')
        blob, meta = (p.read_bytes() for p in paths[:2])
    doc = census(blob, meta)
    if args.build:
        check_literals(args.build, doc["records"])
    for path, data in zip(paths, (blob, meta, (json.dumps(doc, indent=2)+'\n').encode())):
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, str(path))
        print(sha(data), path.name)
    for r in doc['records']:
        print(hex(r['start']), {k: v for k, v in r['comparison'].items() if not isinstance(v, list)})
