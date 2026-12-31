#!/usr/bin/env python3
"""Rebuild and compare node #115 0x5be3400, revm-context-interface JournalEntry::revert (journaled_state/entry.rs).

The function reverts one journal entry against the EvmState map (hashbrown with foldhash) and the transient storage
map. #115 reaches the foldhash per-hasher seed thread-local through a local-dynamic TLS sequence that the linker
relaxed to local-exec. The harness gets the same local-dynamic code by building the revm harness of
RE-002-i11389-revm-foldhash-journal into a cdylib (position-independent code, not PIE). verify.py applies the
x86-64 LD-to-LE relaxation (TLSLD lea plus __tls_get_addr call -> data16 data16 data16 mov rax, fs:0) to the
compiled body and compares the rest with every other relocation field masked.

verify.py              check records.json and body.bin against the target and run the controls
verify.py --write      rebuild, then write body.bin and records.json
verify.py --rebuild    also reproduce the committed body from source
verify.py --register   write the window into the registry shard
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/dep-vendored-revm-journal-entry-revert.json"
LABEL = ("revm-context-interface (41.0.0) <JournalEntry as JournalEntryTr>::revert: undo one journal entry on the "
         "EvmState and transient storage maps (hashbrown get_mut with foldhash), local-dynamic TLS relaxed by the linker")

BODIES = [  # id, label, start, end, feature (unused), symbol substrings
    ["node115-revm-journal-entry-revert-5be3400", LABEL, 0x5be3400, 0x5be3b49, None,
     "JournalEntry$u20$as$u20$revm_context_interface..journaled_state..entry..JournalEntryTr$GT$6revert"],
    ["node115-revm-transient-remove-value-5be3340",
     "revm-state (41.0.0) TransientStorage::remove_value: remove the (address, slot) entry of the transient storage "
     "hashbrown map (foldhash) and return its U256; called from JournalEntry::revert 0x5be3400",
     0x5be3340, 0x5be33fd, None, "10revm_state5types16TransientStorage12remove_value"],
]

SAME_EXTENT_REGISTERED = {  # extents reproduced here but left to another registry entry (none since the 0x5be3340 move)
}
REPLACES = {  # this packet registers the compiled body in place of the first-party clean-room window, whose label
    0x5be3340: "node115-evm-cache-storage-5be3340",  # (revm CacheState::storage foldhash lookup) named other code
}

TLSLD, PLT32, DTPOFF32, TPOFF32 = 20, 4, 21, 23
LD_TO_LE = bytes.fromhex("66666664488b042500000000")  # lea rdi,[rip+x@tlsld]; call __tls_get_addr, relaxed
TLS_GET_ADDR = "__tls_get_addr"

CALLEES = [  # body 0 only: symbol substring, target addresses bound by the masked fields, GOT slot values or None
    ["7get_mutE", [0x5BE2230, 0x5BE2350], None],  # hashbrown HashMap::get_mut, two instances (registered)
    ["16TransientStorage12remove_valueE", [0x5BE3340], None],
    ["10GlobalSeed9init_slowE", [0x64E22E8], [0x1770B40]],  # GOT slot of foldhash GlobalSeed::init_slow
    ["6insertE", [0x5BE1FD0], None],
    ["11rustc_entryE", [0x5BE1E70], None],
]

CONTROLS = (
    "flipped_byte_rejected",
    "truncated_body_rejected",
    "shifted_target_rejected",
    "missing_relocation_rejected",
    "split_operand_binding_rejected",
    "unrelaxed_tls_sequence_rejected",
    "wrong_tls_offset_rejected",
)


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(digest(data) == TARGET_SHA, 'Target digest differs')
        self.data = data
        self.sections = sections(data)
        rows = [s for s in self.sections if s['name'] == '.rela.dyn']
        require(len(rows) == 1, 'Expected one .rela.dyn')
        self.relative = {}
        for at in range(rows[0]['offset'], rows[0]['offset'] + rows[0]['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped {va:#x}')


def object_functions(path):
    """Return candidate FUNC bodies and named relocations from one ELF object."""
    data = path.read_bytes()
    if data[:4] != b'\x7fELF':
        return {}
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
    heads = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]

    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return {}
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b'\0', at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))

    symbols = [struct.unpack_from('<IBBHQQ', body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    found = {}
    for row in BODIES:
        hits = [s for s in symbols if s[1] & 15 == 2 and s[5] and name(s[0]).startswith('_ZN')
                and row[5] in name(s[0])]
        if not hits:
            continue
        require(len(hits) == 1, f'Ambiguous candidate symbol {row[5]}')
        _, _, _, index, value, size = hits[0]
        relocations = []
        for i, head in enumerate(heads):
            if head[1] != 4 or head[7] != index:
                continue
            rows = body(i)
            for at in range(0, len(rows), 24):
                offset, info, addend = struct.unpack_from('<QQq', rows, at)
                if value <= offset < value + size:
                    relocations.append({
                        'offset': offset - value,
                        'width': 4,
                        'kind': info & 0xffffffff,
                        'addend': addend,
                        'symbol': raw(symbols[info >> 32]),
                    })
        relocations.sort(key=lambda r: r['offset'])
        found[row[0]] = (body(index)[value:value + size], relocations)
    return found


def number_symbols(bodies):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups = {}
    out = []
    for raw_body, relocations in bodies:
        new_rels = []
        for r in relocations:
            rc = dict(r)
            short = re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.', rc['symbol'])
            short = re.sub(r'\.LCPI\d+_', '.LCPI_', short)
            short = re.sub(r'\.llvm\.\d+$', '', re.sub(r'17h[0-9a-f]{16}E', 'E', short))
            seen = groups.setdefault(short, [])
            if rc['symbol'] not in seen:
                seen.append(rc['symbol'])
            rc['symbol'] = f'{short}#{seen.index(rc["symbol"]) + 1}'
            new_rels.append(rc)
        out.append((raw_body, new_rels))
    return out


def rebuild():
    with tempfile.TemporaryDirectory(prefix="revm-revert-tg-") as tmp_tg:
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=tmp_tg, CARGO_INCREMENTAL="0")
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--locked", "--quiet",
             "--manifest-path", str(PACKET / "harness/Cargo.toml"), "-p", "revm_revert_cdylib"],
            check=True, env=env)
        found = {}
        for path in sorted((Path(tmp_tg) / "release/deps").glob("revm_revert_cdylib*.rcgu.o")):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f"Two different candidate bodies for {key}")
        require(set(found) == {row[0] for row in BODIES}, "Missing candidate body")
        return number_symbols([found[row[0]] for row in BODIES])


def relax(body, relocations):
    """Apply the linker LD-to-LE relaxation: each TLSLD lea (48 8d 3d) followed by a call to __tls_get_addr
    (e8, PLT32) becomes data16 data16 data16 mov rax, fs:0. Both relocation fields disappear; the DTPOFF32
    fields become TPOFF32 values (kind 23, relaxed_from noted), which the comparison masks and operands() binds."""
    out = bytearray(body)
    kept = []
    skip = set()
    for i, r in enumerate(relocations):
        if r["kind"] != TLSLD:
            continue
        at = r["offset"] - 3
        call = relocations[i + 1] if i + 1 < len(relocations) else None
        require(body[at:at + 3] == bytes.fromhex("488d3d") and call is not None and call["kind"] == PLT32
                and call["offset"] == r["offset"] + 5 and body[call["offset"] - 1] == 0xe8
                and call["symbol"].startswith(TLS_GET_ADDR), "TLSLD sequence is not lea rdi; call __tls_get_addr")
        out[at:at + 12] = LD_TO_LE
        skip.update((i, i + 1))
    for i, r in enumerate(relocations):
        if i in skip:
            continue
        if r["kind"] == DTPOFF32 and skip:
            r = dict(r, kind=TPOFF32, relaxed_from="R_X86_64_DTPOFF32 (LD-to-LE)")
        kept.append(r)
    return bytes(out), kept, len(skip) // 2


def operands(image, row, relocations):
    """Within the body, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in relocations:
        field = row[2] + r["offset"]
        raw = struct.unpack("<i", image.read(field, 4))[0]
        destination = raw if r["kind"] in (DTPOFF32, TPOFF32) else field + raw - r["addend"]
        require(bound.setdefault(r["symbol"], destination) == destination, r["symbol"] + " selects two targets")
    require(len(set(bound.values())) == len(bound), "Two symbols select one target address")
    return {name: hex(va) for name, va in sorted(bound.items())}


def check_callees(image, bound):
    facts = {}
    for part, va, selected in CALLEES:
        hits = [k for k in bound if part in k]
        require(hits, f"no operand {part}")
        got = sorted(int(bound[k], 16) for k in hits)
        if va is not None:
            require(got == sorted(va), f"operand {part} differs: {[hex(g) for g in got]}")
        facts[part] = [hex(g) for g in got]
        if selected is not None:
            require([image.relative.get(g) for g in got] == selected, f"slot of {part} differs")
    return facts


def build_records(image, compiled):
    _, rows = eh_frame_records(image.data, image.sections)
    records, offset = [], 0
    for row, (raw_body, raw_relocations) in zip(BODIES, compiled, strict=True):
        key, label, start, end = row[:4]
        require([r["end"] for r in rows if r["start"] == start] == [end], f"{key} is not one complete FDE")
        target = image.read(start, end - start)
        body, relocations, relaxed = relax(raw_body, raw_relocations)
        result = compare(body, target, relocations)
        require(result["relocation_qualified"], f"{key} differs outside relocations")
        bound = operands(image, row, relocations)
        records.append({
            "id": key, "label": label, "component": "evm", "dependency": "vendored-crates",
            "start": start, "end": end, "source_offset": offset,
            "target_body_sha256": digest(target), "compiled_body_sha256": digest(raw_body),
            "source_body_sha256": digest(body), "relaxed_tls_sequences": relaxed,
            "compiled_relocations": raw_relocations, "relocations": relocations,
            "operand_targets": bound, "callee_facts": check_callees(image, bound) if row is BODIES[0] else {},
            "comparison": result,
        })
        offset += len(raw_body)
    return {
        "schema_version": 1, "packet": PACKET.name,
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
        "records": records,
    }


def load(recorded):
    """compiled.bin holds the compiled (unrelaxed) object bodies."""
    data = (PACKET / "compiled.bin").read_bytes()
    require(len(data) == sum(r["end"] - r["start"] for r in recorded["records"]), "compiled.bin length differs")
    return [(data[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]], r["compiled_relocations"])
            for r in recorded["records"]]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, compiled):
    raw0, rels0 = compiled[0]
    row0 = BODIES[0]
    start0, size0 = row0[2], len(raw0)
    target0 = image.read(start0, size0)
    body0, kept0, _ = relax(raw0, rels0)
    split = [dict(r) for r in kept0]
    split[-1]["symbol"] = split[0]["symbol"]
    tls = [i for i, r in enumerate(kept0) if "relaxed_from" in r]
    wrong = [dict(r) for r in kept0]
    wrong[tls[0]]["symbol"] = "other-tls"
    shifted = bytearray(target0)
    shifted[kept0[tls[0]]["offset"]] ^= 8
    results = (
        not compare(bytes([body0[0] ^ 1]) + body0[1:], target0, kept0)["relocation_qualified"],
        rejected(lambda: compare(body0[:-1], target0, kept0)),
        not compare(body0, image.read(start0 + 16, size0), kept0)["relocation_qualified"],
        not compare(body0, target0, kept0[1:])["relocation_qualified"],
        rejected(lambda: operands(image, row0, split)),
        not compare(raw0, target0, kept0)["relocation_qualified"],
        len(tls) == 2 and struct.unpack("<i", target0[kept0[tls[0]]["offset"]:][:4])
        == struct.unpack("<i", target0[kept0[tls[1]]["offset"]:][:4]) and rejected(lambda: operands(image, row0, wrong)),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f"Control failed: {name}")


def windows(recorded):
    rel = PACKET.relative_to(ROOT).as_posix()
    rows = []
    for i, r in enumerate(recorded["records"]):
        if r["start"] in SAME_EXTENT_REGISTERED:
            continue
        rows.append({
            "id": r["id"], "label": r["label"], "component": r["component"], "dependency": r["dependency"],
            "target": "node115", "start": r["start"], "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {"path": f"{rel}/body.bin", "encoding": "binary", "offset": r["source_offset"],
                       "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
            "source_kind": ("rustc 1.95.0 ThinLTO cdylib build of revm 41.0.0 (revm-context-interface 41.0.0); "
                            "compiled object body, LD-to-LE TLS relaxation applied before comparison"),
            "boundary_basis": "Complete .eh_frame .text FDE and complete compiler function",
            "evidence": f"{rel}/records.json",
            "relocations": {"path": f"{rel}/records.json", "pointer": ["records", i, "relocations"]},
        })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild, then write compiled.bin, body.bin and records.json")
    ap.add_argument("--rebuild", action="store_true", help="also reproduce the committed body from source")
    ap.add_argument("--register", action="store_true", help="write the window into the registry shard")
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        compiled = rebuild()
        (PACKET / "compiled.bin").write_bytes(b"".join(b for b, _ in compiled))
        (PACKET / "body.bin").write_bytes(b"".join(relax(b, r)[0] for b, r in compiled))
        (PACKET / "records.json").write_text(json.dumps(build_records(image, compiled), indent=2) + "\n")
    recorded = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    compiled = load(recorded)
    require((PACKET / "body.bin").read_bytes() == b"".join(relax(b, r)[0] for b, r in compiled), "body.bin is not the relaxed compiled body")
    if args.rebuild:
        require(rebuild() == compiled, "Rebuild differs from the committed bodies")
    require(build_records(image, compiled) == recorded, "Recorded comparison differs")
    controls(image, compiled)
    if args.register:
        SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows(recorded)}, separators=(",", ":")) + "\n")
        index_path = ROOT / "research/byte-windows.json"
        index = json.loads(index_path.read_text())
        shard = SHARD.relative_to(ROOT).as_posix()
        if shard not in index["shards"]:
            index["shards"].append(shard)
        for name in ("body.bin", "compiled.bin", "records.json"):
            index["evidence_sha256"][f"{PACKET.relative_to(ROOT).as_posix()}/{name}"] = digest((PACKET / name).read_bytes())
        index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n")
    n = len(recorded["records"])
    for r in recorded["records"]:
        c = r["comparison"]
        print("PASS {:#x}..{:#x}: {} bytes, {} raw-equal, {} relocations, {} relaxed TLS sequence(s), 0 other differences".format(
            r["start"], r["end"], c["bytes"], c["raw_equal_bytes"], len(r["relocations"]), r["relaxed_tls_sequences"]))
    print(f"PASS {n} FDE, {len(CONTROLS)} controls" + (", rebuilt" if args.rebuild else ""))


if __name__ == "__main__":
    main()
