"""Replay field 36 only. The ELF is data for the repository's Python interpreter."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i11359-pair-a"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__ or ROOT != Path.cwd():
    raise SystemExit("run from the repository root with assertions enabled")
base = runpy.run_path(str(HERE.parent / "RE-009-node115-delayed-shared-actions/replay.py"))
X, P, R = (base[k] for k in ("X", "P", "R"))
# Two older packets use different modules named emulate. P already holds its reference.
sys.modules.pop("emulate")
reader = runpy.run_path(str(HERE.parent / "RE-012-i11358-state-file-trackers/verify.py"))
from abci_hash_slots_115 import bind
import capstone

NAME = "reserve_accumulators"
PREFIX = b"\xb4" + NAME.encode()
A = X.HEAP_BASE
FIELD, DATA = A + 0x5000, A + 0x6000
SER, VEC, OUT, RESULT = A + 0x2000, A + 0x2100, A + 0x20000, A + 0x3000
TAG = 1 << 63
VISIT, CREATE = 0x430A330, 0x430A2D0
WIRE = {0x5676F80, 0x4DAA150, 0x52CA490, 0x57CF860, 0x57CEBA0, 0x57D0B20,
        0x51362C0, 0x531F560, 0x57D00B0, 0x57D0510, 0x57D0750, 0x57D0250,
        0x57D08E0, 0x58DE5A0, 0x57CE100, 0x4E380C0, 0x4D76E60, 0x52F0080,
        0x5324F50, 0x5306E90}
DESC = (0x64A85C0, 0x6474070, 0x6477F48, 0x6473FF8, 0x6484E70, 0x6484E98,
        0x6482800, 0x6484EC0, 0x64828C8, 0x6484B00, 0x64742B8, 0x64788E0,
        0x64787F8, 0x648E1F0)
KEYS = (0, 1, 126, 127, 128, 254, 255, 256, 257, 65535, 65536, 2**32-1, 2**32,
        TAG-1, TAG, 2**64-1)


def q(*words):
    return struct.pack("<" + "Q"*len(words), *words)


def row(i):
    # Distinct columns, including -0.0. Dirty bytes past absent date.
    return q(KEYS[i]) + struct.pack("<ddd", -float(i), i + .25, i + 1.5) + (
        q(KEYS[15-i], 0xFEEDFACE << 32, 0xBAD0BAD0BAD0BAD0, KEYS[(i+5)%16],
          KEYS[(i+9)%16]) + struct.pack("<d", i + 2.125))


def ring(rows, head):
    cap = len(rows) + 2
    buf = bytearray(b"\xdd" * (80*cap))
    for i, r in enumerate(rows):
        at = (i+head) % cap * 80
        buf[at:at+80] = r
    return [(FIELD, q(cap, DATA, head, len(rows))), (DATA, bytes(buf))]


def tree(rows):
    # The child at the lower address is deliberately the right child.
    n = len(rows)
    root, left, right = DATA, DATA + 0x1000, DATA + 0x800

    def node(ptr, records, edge=0, children=()):
        buf = bytearray(b"\xcc"*0x380)
        struct.pack_into("<Q", buf, 0, 0 if ptr == root else root)
        struct.pack_into("<HH", buf, 0x378, edge, len(records))
        for j, r in enumerate(records):
            buf[8+8*j:16+8*j] = r[:8]
            buf[96+72*j:168+72*j] = r[8:]
        return ptr, bytes(buf) + q(*children)

    blocks = [(FIELD, q(TAG, root if n else 0, int(n > 11), n))]
    if n > 11:
        blocks += [node(root, rows[7:8], children=(left, right)),
                   node(left, rows[:7]), node(right, rows[8:], 1)]
    elif n:
        blocks.append(node(root, rows))
    return blocks


def pack(blocks):
    return blocks[0][1] + b"".join(q(p, len(b)) + b for p, b in blocks[1:])


def rust(data, *args):
    return subprocess.check_output([WORK / "child", *args], input=data).decode().splitlines()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def replay(col, blocks, reached, log, label):
    m, mem = col.m, col.m.memory
    methods = {col.image.relative()[d+k] for d in DESC for k in (24, 32)}
    methods.update((0x3C69BC0, 0x37C5760, 0x41AD9A0, 0x41AD070, 0x41AD060,
                    0x1419900, 0x14199B0, 0x41AE280, 0x41ADC70, 0x41C70D0))
    is_tree = blocks[0][1][:8] == q(TAG)
    nonempty = blocks[0][1][24:] != q(0)
    outputs = []
    for named in (1, 0):
        col._fresh(blocks + [(SER, q(VEC) + bytes([0, 4, 0, named, 0])),
                             (VEC, q(65536, OUT, 0))])
        m.real = WIRE
        m.seen.clear()
        assert m.run(0x5676F80, {X.RDI: RESULT, X.RSI: SER, X.RDX: FIELD}) == RESULT
        assert mem.read(RESULT, 8) == TAG+4 and mem.bytes_at(VEC, 16) == q(65536, OUT)
        assert (0x51362C0 in m.seen) == is_tree
        assert (0x4D76FF2 in m.seen) == nonempty
        assert not col.allocated
        outputs.append(mem.bytes_at(OUT, mem.read(VEC+16, 8)))
        reached.update(m.seen & col.image.fde_ends.keys())
    node = P.V.SCRATCH
    col._fresh(blocks)
    m.seen.clear()
    assert col._real(CREATE, {X.RDI: node}, methods) == node & 255
    assert col._real(VISIT, {X.RDI: FIELD, X.RSI: node}, methods) == 4
    t, kept = col.read_tree(node)
    assert not col.leaks(kept)
    assert (0x37C5760 in m.seen) == is_tree
    reached.update(m.seen & col.image.fde_ends.keys())
    outputs.extend(bytes.fromhex(s) for s in R.digest_lines(t))
    actual = rust(pack(blocks))
    expected = [b.hex() for b in outputs]
    assert actual == expected, (label, actual, expected)
    header = struct.unpack("<4Q", blocks[0][1])
    log.append("\t".join([label, *map(hex, header), sha(pack(blocks)), *map(sha, outputs[:3]), expected[3]]))
    return outputs


def read(vm, data):
    result = vm.run(NAME, data)
    status, detail = reader["small"].outcome(36, data, result)
    assert rust(data, "read") == [status + "\t" + detail]
    if status == "err":
        return detail, None, None
    mem = result.m.memory
    cap, ptr, head, n = struct.unpack("<4Q", mem.bytes_at(result.frame+0x3c0, 32))
    # Keep both spans of the returned ring. Only the arena address changes.
    assert n <= cap <= 256
    storage = mem.bytes_at(ptr, 80*cap) if cap else b""
    blocks = [(FIELD, q(cap, DATA, head, n)), (DATA, storage)]
    rows = [mem.bytes_at(ptr+80*((head+i) % cap), 80) for i in range(n)]
    return detail, rows, blocks


def run(image):
    slot = bind(image.blob)["slots"][36]
    assert [slot[k] for k in ("box_field", "vtable", "method_0", "method_1")] == [
        "0x4038", "0x64a85c0", hex(VISIT), hex(CREATE)]
    reader["small"].check_static(image)
    vm = reader["maps"].Reader(image)
    col = P.PCollector(image)
    reached, cases = set(), {}
    log = ["case\tcapacity_or_tag\tbase\thead_or_height\tcount\tinput_sha256\tnamed_sha256\tpositional_sha256\tnode_sha256\tdigest"]
    def check(blocks, label):
        return replay(col, blocks, reached, log, label)

    for n in (0, 1, 6, 11, 15, 16):
        rows = list(map(row, range(n)))
        first = check(ring(rows, 0), f"{n}-linear")
        assert first == check(ring(rows, n+1), f"{n}-tail")
        assert first == check(tree(rows), f"{n}-tree")
        named, positional, encoded, digest = first
        assert named.startswith(PREFIX)
        assert positional.startswith(b"\xdc\x00\x10" if n == 16 else bytes([0x90+n]))
        for mode, value in zip(("named", "positional"), (named[len(PREFIX):], positional)):
            detail, got, recovered = read(vm, value)
            assert got is not None and len(got) == n
            assert all(u[:44]+u[56:] == v[:44]+v[56:] for u, v in zip(rows, got))
            assert first == check(recovered, f"{n}-read-{mode}")
        cases[n] = dict(named=named.hex(), positional=positional.hex(),
                        node=encoded.hex(), digest=digest.hex())
        print(f"{n:2} rows: named={len(named)} positional={len(positional)} node={len(encoded)} {digest.hex()}", flush=True)
    # Neither writer sorts the spans. The reader restores key order.
    reverse = check(ring([row(1), row(0)], 3), "reverse")
    ascending = check(tree([row(0), row(1)]), "sorted")
    assert all(a != b for a, b in zip(reverse, ascending))
    for mode, value in zip(("named", "positional"), (reverse[0][len(PREFIX):], reverse[1])):
        _, ordered, recovered = read(vm, value)
        assert ordered and check(recovered, f"reverse-read-{mode}") == ascending
    for case, output in (("reverse", reverse), ("sorted", ascending)):
        cases[case] = {k: v.hex() for k, v in zip(("named", "positional", "node", "digest"), output)}
    bad = bytearray(row(0))
    struct.pack_into("<d", bad, 24, -1.)
    neg = check(tree([bad]), "negative-duration")
    cases["negative_duration"] = {k: v.hex() for k, v in zip(("named", "positional", "node", "digest"), neg)}
    one = bytes.fromhex(cases[1]["positional"])
    named = bytes.fromhex(cases[1]["named"])[len(PREFIX):]
    mutations = {
        "truncated_integer": one[:-1],
        "reserved_key": one[:2] + b"\xc1" + one[3:],
        "pair_arity": b"\x91\x91" + one[2:],
        "duplicate_key": b"\x92" + 2*one[1:],
        "missing_spot": named.replace(b"spot", b"Spot"),
        "wrong_clock": named.replace(b"time\xc0", b"time\xc2"),
        "negative_named": neg[0][len(PREFIX):],
        "negative_positional": neg[1],
    }
    errors = {}
    for label, value in mutations.items():
        detail, got, recovered = read(vm, value)
        print(label, detail, flush=True)
        assert got is None
        errors[label] = dict(value=value.hex(), error=detail)
    t = tree([row(i) for i in range(16)])
    malformed = {
        "missing_right": t[:-1],
        "truncated_child": t[:-1] + [(t[-1][0], t[-1][1][:0x379])],
        "bad_parent": t[:-1] + [(t[-1][0], q(0) + t[-1][1][8:])],
        "wrong_count": [(FIELD, t[0][1][:24] + q(15))] + t[1:],
        "repeated_key": ring([row(0), row(0)], 0),
        "present_clock": tree([row(0)[:40] + b"\x01" + row(0)[41:]]),
    }
    for blocks in malformed.values():
        assert rust(pack(blocks)) == ["unsupported"]
    assert len(log)-1 == 35 and len(errors) == 8 and len(malformed) == 6
    return dict(cases=cases, rejected=errors, unsupported=list(malformed)), reached, log


def evidence(image, reached):
    from elf_index import unwind_index
    focus = reached | {0x4E4AF80, 0x4E4B3F0, 0x5480950, 0x5481900, 0x4E34CE0,
                       0x54423C0, 0x2FD7260, 0x3302C50, 0x3127230, 0x32FB020}
    _, header = unwind_index(image.blob)
    indexed = {r["start"]: r["fde"] for r in header if r["start"] in focus}
    assert set(indexed) == focus and WIRE <= reached
    fdes = ["start\tend_exclusive\tfile_offset\tfde_va\trole\tbody_sha256"]
    sites = ["fde_start\tva\tbytes\tinstruction"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    selected = {
        0x4E34FFC, 0x54427A5, 0x4E4AFF1, 0x4E4B010, 0x4E4B461, 0x4E4B480, 0x54809C1, 0x548131B,
        0x5481328, 0x54822CB, 0x54822D8, 0x5676F8B, 0x5676F91, 0x5676FA3, 0x5676FBC,
        0x4DAA15E, 0x4DAA1C5, 0x4DAA1C9, 0x4DAA22B, 0x52CA52F, 0x52CA675, 0x52CA681,
        0x52CA6A8, 0x52CA731, 0x52CA775, 0x52CA83A, 0x58DE638, 0x58DE67D, 0x58DE69D,
        0x58DE70A, 0x4D76ECF, 0x4D76F17, 0x4D76F85, 0x4D76FC6, 0x4D76FC9, 0x4D76FE5,
        0x4D76FF2, 0x4D77002, 0x430A330, 0x3C69D6E, 0x3C69D75, 0x3C69DF5, 0x3C69EC0,
        0x2FD7DAC, 0x4513377, 0x430A16A, 0x430A17F, 0x430A194, 0x430A1A9,
    }
    for start in (0x37C5760, 0x51362C0):
        selected.update(start+i for i in (0x2b, 0x70, 0x10f, 0x1c1, 0x1c5, 0x1c9, 0x1cd))
    hashes = {}
    for va in sorted(focus):
        _, end = image.exact_fde(va)  # Image parses .eh_frame independently of the header.
        off = image.offset(va)
        raw = image.blob[off:off+end-va]
        hashes[va] = hashlib.sha256(raw).hexdigest()
        role = "writer" if va in WIRE else "collector" if va in reached else "context"
        fdes.append(f"{va:#x}\t{end:#x}\t{off:#x}\t{indexed[va]:#x}\t{role}\t{hashes[va]}")
        for i in md.disasm(raw, va):
            if i.address not in selected:
                continue
            selected.remove(i.address)
            sites.append(f"{va:#x}\t{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}")
    assert not selected, [hex(k) for k in selected]
    # Inspect just these starts, one registry shard at a time. Never read the catalogue.
    registry = ["start\twindow\tregistry"]
    index = "research/byte-windows.json"
    shards = json.loads(Path(index).read_text())["shards"]
    for path in [index, *shards]:
        for w in json.loads(Path(path).read_text())["windows"]:
            va = w["start"]
            if va in focus and w["target"] == "node115":
                assert w["end"] == image.fde_ends[va] and w["target_body_sha256"] == hashes[va]
                registry.append(f"{va:#x}\t{w['id']}\t{path}")
    print(f"FDEs {len(focus)}, reached writer/collector entries {len(reached)}, registry matches {len(registry)-1}")
    return {"fde.tsv": fdes, "sites.tsv": sites, "registry.tsv": registry[:1] + sorted(registry[1:])}


if __name__ == "__main__":
    print(HERE.name, SHA, "capstone", capstone.__version__)
    image = X.load_image(expected=SHA)
    results, reached, log = run(image)
    files = {name: "\n".join(lines) + "\n" for name, lines in evidence(image, reached).items()}
    files["comparisons.tsv"] = "\n".join(log) + "\n"
    files["records.json"] = json.dumps(dict(sha256=SHA, **results), indent=2) + "\n"
    for name, data in files.items():
        if sys.argv[1:] == ["--scratch"]:
            (WORK / name).write_text(data)
        else:
            assert not sys.argv[1:] and (HERE / name).read_bytes() == data.encode(), name
    print("PASS 35 comparisons x (named + positional + compact + digest), 14 accepted reads, 8 rejections, 6 unsupported images")
