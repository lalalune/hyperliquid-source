"""Static integer map and token vector pretty serializers for RE-001, node #115."""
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
WINDOW_PREFIX = 'node115-pretty-collections-'
# Reuse the MIT pair-sequence ELF reader, cargo build and individual operand checks.
spec = importlib.util.spec_from_file_location(
    'pair_probe', ROOT / 'research/work-items/RE-002-node115-json-l1map-pair-seq/compare.py')
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
pair.HERE = HERE
sha, require = pair.digest, pair.require
from byte_progress import compare, load_registry


START = 0x4616250
END = 0x46169b0


def key_writer(t):
    # Check the original object, without the subsequent placement.
    p = ROOT / "research/work-items/RE-002-node115-json-vec-integers-link"
    doc = json.loads((p / "linked-comparison.json").read_bytes())
    require(doc["target_sha256"] == pair.SHA, "helper target")
    a = 0x37be790
    row, = [r for r in doc["records"] if r["start"] == a]
    require("write_u64" in row["source_symbol"] and row["end"] == t.fde[a] == a+434, "key writer")
    source = (p / "source-code.bin").read_bytes()[row["source_offset"]:][:434]
    require(sha(source) == row["source_sha256"], "key writer object")
    fields = [dict(offset=o, width=4, kind=k, addend=d) for o, k, d, _ in row["fields"]]
    result = compare(source, t.read(a, 434), fields)
    require(result["relocation_qualified"], "external key writer")
    return dict(symbol=row["source_symbol"], comparison=result, fields=fields)


def controls(source, target, start, fields, refs, expected):
    require(all(f["kind"] in (2, 4, 9) and f["width"] == 4 and f["addend"] == -4
                for f in fields), "field scope")
    for ref in refs:
        dest = expected.get(ref["offset"], 0x64df508 if ref["symbol"] == "memcpy" else 0x43bd910)
        require(int(ref["va"], 16) == dest, "unexpected operand destination")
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


def token_record(t, writer, code, index, windows, ledger):
    start, end = 0x45fbd30, 0x45fc068
    with ledger.open() as f:
        row, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(start)]
    require(row[1:4] == [hex(end), "824", ""] and not row[-1], "token ledger")
    require(t.fde[start] == end and t.fde[0x3c43ae0] == 0x3c43de3, "token FDE")
    call = t.read(0x3c43bae, 5)
    require(call[0] == 0xe8 and 0x3c43bb3 + struct.unpack("<i", call[1:])[0] == start, "token caller")
    require(t.read(0x3c43b79, 4) == bytes.fromhex("488d7318"), "token vector at 24")
    literals = {}
    for site, literal in [(0x3c43b5b, b"token_infos"), (0x3c43f61, b"deployer"),
                          (0x3c43f88, b"spec"), (0x3c43ff2, b"spots"), (0x3c4410e, b"full_name")]:
        op = t.read(site, 7)
        va = site + 7 + struct.unpack_from("<i", op, 3)[0]
        require(op[:3] == bytes.fromhex("488d35") and t.read(va, len(literal)) == literal, "key literal")
        literals[hex(site)] = [hex(va), literal.decode()]
    target = t.read(start, end-start)
    fields = pair.strip(writer)
    score = compare(code(writer), target, fields)
    require(score["relocation_qualified"] and score["relocation_bytes"] == 56, "token comparison")
    refs, bad = pair.bind(t, start, writer, code, index, windows)
    payload, = bad
    require(payload["offset"] == 368 and "TokenInfo" in payload["symbol"] and
            payload["va"] == "0x3c43f00" and t.fde[0x3c43f00] == 0x3c44283, "token writer")
    require(index[payload["symbol"]][0]["length"] == 553, "payload witness")
    payload["bound"] = "token record by caller, stride and field names only, unmatched"
    expected = {368: 0x3c43f00, 801: 0x6493860, 807: 0x64df520, 814: 0x6493890, 820: 0x64df848}
    controls(code(writer), target, start, fields, refs, expected)
    return dict(start=start, end=end, caller=hex(0x3c43ae0), site=hex(0x3c43bae), literals=literals,
                call_hex=call.hex(), body=writer["name"], source_offset=writer["offset"],
                source_body_sha256=writer["sha256"], target_body_sha256=sha(target),
                comparison=score, relocations=fields, bindings=refs)


def census(blob, meta):
    t = pair.Target()
    require(t.fde[START] == END and t.fde[0x465ba50] == 0x465bba8, "FDE extents")
    ledger = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        row, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(START)]
    require(row[1:4] == [hex(END), "1888", ""] and not row[-1], "ledger")
    call = t.read(0x465bb56, 5)
    require(call[0] == 0xe8 and 0x465bb5b + struct.unpack("<i", call[1:])[0] == START, "caller")
    require(t.read(0x465bb02, 4) == bytes.fromhex("48c1e204"), "stride")
    target = t.read(START, END-START)
    windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
    index = collections.defaultdict(list)

    def code(c):
        return blob[c["offset"]:][:c["length"]]

    writers = []
    for c in json.loads(meta)["bodies"]:
        require(sha(code(c)) == c["sha256"], "body digest")
        index[c["name"]].append(c)
        if c["writer"]:
            writers.append(c)
    token, = [c for c in writers if "TokenInfo" in c["name"]]
    writers.remove(token)
    tokens = token_record(t, token, code, index, windows, ledger)
    require(len(writers) == 3 and all(c["length"] == len(target) for c in writers), "probe count")
    chosen, = [c for c in writers if "::N64" in c["name"]]
    twin, = [c for c in writers if "NonZero" in c["name"]]
    control, = [c for c in writers if c["name"].endswith("Key, u64>>")]
    fields = pair.strip(chosen)
    require(code(chosen) == code(twin) and fields == pair.strip(twin), "ambiguous type")
    require(len(fields) == 30 and all(f["width"] == 4 and f["addend"] == -4 and
            f["kind"] in (2, 4, 9) for f in fields), "relocation scope")
    score = compare(code(chosen), target, fields)
    require(score["relocation_qualified"] and score["relocation_bytes"] == 120, "whole function")
    negative = compare(code(control), target, pair.strip(control))
    require(len(negative["non_relocation_difference_offsets"]) == 197, "plain u64 control")
    refs, bad = pair.bind(t, START, chosen, code, index, windows)
    key, = bad
    require(key["offset"] == 764 and "write_key" in key["symbol"] and key["va"] == "0x37be790",
            "only key writer differs")
    require(index[key["symbol"]][0]["length"] == 124, "local key writer")
    key["bound"] = "separate write_u64 object, local wrapper differs"
    tree, = [r for r in refs if "btree::map::Iter" in r["symbol"]]
    require(tree["va"] == "0x37c3750" and index[tree["symbol"]][0]["length"] == 496
            and t.fde[0x37c3750] == 0x37c3960, "tree step")
    expected = {326: 0x37c3750, 764: 0x37be790, 942: 0x3d169d0,
                1865: 0x6493860, 1871: 0x64df520, 1878: 0x6493890, 1884: 0x64df848}
    controls(code(chosen), target, START, fields, refs, expected)
    record = dict(start=START, end=END, caller=hex(0x465ba50), site=hex(0x465bb56),
                  call_hex=call.hex(), body=chosen["name"], other_type=twin["name"],
                  source_offset=chosen["offset"], source_body_sha256=chosen["sha256"],
                  target_body_sha256=sha(target), comparison=score, relocations=fields, bindings=refs)
    return dict(work_item="RE-001", target_sha256=pair.SHA, records=[record, tokens],
                key_writer=key_writer(t), plain_u64_control=negative)


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + '/census.json', REL + '/bodies.bin'
    rows = []
    for i, r in enumerate(records):
        addr = r['start']
        if r['end'] <= addr: raise ValueError('inverted range')
        rows.append(dict(id=WINDOW_PREFIX + format(addr, 'x'), start=addr, end=r['end'],
                         component='foundation' if addr == START else 'assets', dependency='vendored-crates', target='node115',
                         dependency_identity='vendored-crates:serde_core',
                         label="serde_core 1.0.229 collect_seq, serde_json PrettyFormatter, " +
                               ("integer map pairs, stride 16" if addr == START else "token_infos, stride 344"),
                         source_kind='rustc 1.95.0 object, pretty collections probe',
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
    for path, data in zip(paths, (blob, meta, (json.dumps(doc, indent=2)+'\n').encode())):
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, str(path))
        print(sha(data), path.name)
    for r in doc['records']:
        print(hex(r['start']), {k: v for k, v in r['comparison'].items() if not isinstance(v, list)})
