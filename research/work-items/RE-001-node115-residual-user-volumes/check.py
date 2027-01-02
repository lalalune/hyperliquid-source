"""RE-001 #3929. Sparse UserBalance and fee volumes on the user_states route."""
import csv
import json
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
prior = runpy.run_path(str(ITEMS/"RE-001-node115-fee-volume-writers/census.py"))
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

sha, reader = prior["sha"], prior["reader"]
AC, SR, BAL = 0x3674bc0, 0x3675580, 0x3bfff90
ROWS = {AC: ("PairAC", "AddCrossScaledVlm", "fees", "ac"),
        SR: ("PairSR", "ScaledAndRawVlm", "fees", "sr"),
        BAL: ("UserBalance", "UserBalance", "assets", "the")}
MAP, ARRAY, UINT, RESERVE = 0x3d4f9a0, 0x3d50540, 0x3d51450, 0x43bd910
ROLES = {MAP: "write_map_len", ARRAY: "write_array_len", UINT: "write_uint",
         RESERVE: "do_reserve_and_handle"}
PEERS = {AC: 0x4d764f0, SR: 0x4d77290, BAL: 0x4d79060, MAP: 0x57cdfd0,
         ARRAY: 0x57cee80, UINT: 0x57cfd20, RESERVE: 0x5963a10, 0x3d52310: 0x57d0b20,
         0x43bd550: 0x5963650}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def body(t, a):
    return t.read(a, t.fde[a]-a)


def decode(t, a):
    raw = body(t, a)
    ins = {i.address: i for i in MD.disasm(raw, a)}
    if not (sum(i.size for i in ins.values()) == len(raw)):
        raise AssertionError()
    return ins


def routes(t):
    calls = {
        0x3c13960: {0x3c13fb2: 0x41c6110, 0x3c13fd2: 0x417a2c0},
        0x417a2c0: {0x417a6f4: 0x3bff1d0},
        0x3bff1d0: {0x3bff3eb: 0x4194940, 0x3bff52c: 0x414df50, 0x3bff586: SR},
        0x4194940: {0x4194a9b: 0x41bfb40, 0x4194b35: 0x41bfb40},
        0x41bfb40: {0x41bfc78: BAL},
        0x414df50: {0x414e0cb: 0x41c29e0, 0x414e165: 0x41c29e0},
        0x41c29e0: {0x41c2b18: AC},
        0x3bea4b0: {0x3bea83f: 0x414df50, 0x3bea90e: SR},
        0x44f8850: {0x44f8886: 0x41c6610, 0x44f8960: 0x41845b0},
        0x41845b0: {0x418472b: 0x41c31a0, 0x41847c5: 0x41c31a0},
        0x41c31a0: {0x41c32d8: SR},
    }
    result = []
    for start, sites in calls.items():
        ops = decode(t, start)
        for pc, dest in sites.items():
            if not (ops[pc].mnemonic == "call" and ops[pc].op_str == hex(dest) and dest in t.fde):
                raise AssertionError()
            result.append(dict(parent=start, end=t.fde[start], site=pc, dest=dest,
                               call=ops[pc].bytes.hex()))
    ops = decode(t, 0x3bff1d0)
    for pc, key in zip([0x3bff31e, 0x3bff459, 0x3bff570], "bDS", strict=True):
        if not (ops[pc].bytes == bytes([0xc6, 4, 0x31, ord(key)])):
            raise AssertionError()
        result.append(dict(site=pc, key=key, store=ops[pc].bytes.hex()))
    for start, pc, key in [(0x3c13960, 0x3c13fa1, b"user_states"),
                           (0x44f8850, 0x44f886e, b"daily_exchange_scaled_and_raw_vlms")]:
        ops = decode(t, start)
        if not (ops[pc].mnemonic == "lea" and "rip" in ops[pc].op_str):
            raise AssertionError()
        va = pc+7+ops[pc].disp
        if not (ops[pc+7].op_str == "edx, "+hex(len(key)) and t.read(va, len(key)) == key):
            raise AssertionError()
        result.append(dict(site=pc, key=key.decode(), address=va, load=t.read(pc, 12).hex()))
    return result


def peers(t):
    # Compare the separate target graphs. Only calls may move. Both
    # allocator paths must converge on the very same dynamic relocation.
    out = []
    for a, b in PEERS.items():
        edges = []
        for x, y in zip(decode(t, a).values(), decode(t, b).values(), strict=True):
            if not (x.address-a == y.address-b and x.size == y.size):
                raise AssertionError()
            if x.mnemonic != "call":
                if not (x.bytes == y.bytes):
                    raise AssertionError()
                continue
            if not (x.bytes[:-4] == y.bytes[:-4]):
                raise AssertionError()
            if x.bytes[0] == 0xe8:
                u, v = x.operands[0].imm, y.operands[0].imm
                if not (PEERS[u] == v):
                    raise AssertionError()
            else:
                if not (x.bytes[:2] == b"\xff\x15"):
                    raise AssertionError()
                u, v = x.address+6+x.disp, y.address+6+y.disp
                if not (u == v and u in (0x64df498, 0x64df580, 0x64df588, 0x64df590, 0x64df480)):
                    raise AssertionError()
                if not (t.rela[u][:2] == (8, 0) and t.rela[u][2] in t.fde):
                    raise AssertionError()
            edges.append([x.address, u, y.address, v])
        out.append(dict(start=a, peer=b, length=len(body(t, a)), calls=edges,
                        sha256=sha(body(t, a)), peer_sha256=sha(body(t, b))))
    return dict(graph=out, slots={q: t.rela[q] for q in (0x64df498, 0x64df580, 0x64df588, 0x64df590, 0x64df480)})


def inspect(t, root):
    funcs = list(prior["objects"](root/"target"))
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    ledger = ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    blob, records, helpers = b"", [], {}
    for a, (name, _, _, keys) in ROWS.items():
        raw = body(t, a)
        if not (scope[hex(a)][1:4] == [hex(t.fde[a]), str(len(raw)), ""]):
            raise AssertionError()
        sym, code, ops, obj = next(f for f in funcs if name+"$GT$9serialize" in f[0])
        if not (len(code) == len(raw)):
            raise AssertionError()
        mask = prior["fields"](ops)
        stats = compare(code, raw, mask)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        if a != BAL:
            if not (not compare(code, body(t, SR if a == AC else AC), mask)["relocation_qualified"]):
                raise AssertionError()
        ins = decode(t, a)
        stores = [i.bytes[-1] for i in ins.values() if i.bytes[:3] == b"\xc6\x04\x31"]
        if not (bytes(stores) == b"".join(bytes([0xa1, ord(c)]) for c in keys)):
            raise AssertionError()
        masked, bindings = set(), []
        dests = [MAP, ARRAY]+[UINT]*len(keys)+[RESERVE]*(2*len(keys))
        for (q, kind, add, callee), dest in zip(ops, dests, strict=True):
            if not ((kind, add) == (4, -4) and code[q:q+4] == bytes(4)):
                raise AssertionError()
            if not (ROLES[dest] in callee and ins[a+q-1].bytes[0] == 0xe8):
                raise AssertionError()
            if not (ins[a+q-1].op_str == hex(dest) and t.dest(a, {"offset": q, "addend": add}) == dest):
                raise AssertionError()
            masked.update(range(q, q+4))
            bad = bytearray(raw)
            bad[q] ^= 1
            if not (compare(code, bad, mask)["relocation_qualified"]):
                raise AssertionError()
            if not (a+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != dest):
                raise AssertionError()
            bindings.append(dict(site=a+q-1, symbol=callee, target=dest))
            if dest not in helpers:
                (_, child, child_ops, _), = [f for f in funcs if f[0] == callee]
                other = body(t, dest)
                helpers[dest] = dict(symbol=callee, source_length=len(child), target_length=len(other),
                                     source_sha256=sha(child), target_sha256=sha(other))
                if len(child) == len(other):
                    hmask = prior["fields"](child_ops)
                    helpers[dest].update(relocations=hmask, comparison=compare(child, other, hmask))
            if not (helpers[dest]["symbol"] == callee):
                raise AssertionError()
        for q in set(range(len(raw)))-masked:
            bad = bytearray(raw)
            bad[q] ^= 1
            if not (not compare(code, bad, mask)["relocation_qualified"]):
                raise AssertionError()
        records.append(dict(start=a, end=t.fde[a], symbol=sym, source_offset=len(blob),
                            source_body_sha256=sha(code), target_body_sha256=sha(raw),
                            target_hex=raw.hex(), relocations=mask, bindings=bindings, comparison=stats,
                            frame=prior["frame"](obj, sym, image.frame(a))))
        blob += code
    return blob, dict(target_sha256=reader.SHA, records=records, helpers=helpers,
                      callers=routes(t), target_peers=peers(t))


def register(doc, files):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    source, ev = map(str, files)
    pins = {str(p): sha(b) for p, b in files.items()}
    existing = load()["windows"]
    groups = {}
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        _, label, owner, _ = ROWS[a]
        key = f"node115-residual-user-volumes-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < end and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        groups.setdefault(owner, []).append(dict(
            id=key, component=owner, target="node115", start=a, end=end, evidence=ev,
            label=f"{label} sparse MessagePack writer ({a:#x})",
            boundary_basis="Complete FDE, decoded callers, STT_FUNC and matching unwind",
            source_kind="Rust 1.95.0 ThinLTO derived Serialize, three probe units",
            source=dict(path=source, offset=r["source_offset"], length=end-a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    for owner, windows in groups.items():
        upsert_windows(windows, shard=f"research/byte-windows/fp-{owner}.json", evidence=pins)


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    t = reader.Target()
    left, right = map(Path, sys.argv[1:3])
    if not (left.resolve() != right.resolve()):
        raise AssertionError()
    blob, doc = inspect(t, left)
    if not ((blob, doc) == inspect(t, right)):
        raise AssertionError()
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": (json.dumps(doc, indent=2)+"\n").encode()}
    for path, data in files.items():
        if sys.argv[3:]:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
        print(sha(data), path.name)
    print("Linux x86-64 #115", reader.SHA)
    for r in doc["records"]:
        s = r["comparison"]
        print(hex(r["start"]), hex(r["end"]), s["raw_equal_bytes"], "raw,",
              s["equal_non_relocation_bytes"], "outside", len(r["bindings"]), "calls")
    for a, h in doc["helpers"].items():
        print(hex(a), h["source_length"], h["target_length"], h.get("comparison", {}).get("relocation_qualified"))
    print("Both builds agree. Stable mutations, call redirects, shorter frames and swapped pairs rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
