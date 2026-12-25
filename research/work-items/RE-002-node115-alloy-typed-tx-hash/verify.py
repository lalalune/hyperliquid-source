#!/usr/bin/env python3
"""Rebuild and compare four node #115 alloy-consensus 2.1.1 TxHashable::tx_hash bodies (EIP-2930, 1559, 4844, 7702).

Each body is the out-of-line tx_hash_with_type of one typed transaction, called by the OnceLock initializer
(call_once_force closure and its vtable shim) of Signed<T>::hash. Each type is built on its own (cargo feature)
at the codegen-unit count given in BODIES.

verify.py                 check records.json and body.bin against the target and run the controls
verify.py --write         rebuild all four, then write body.bin and records.json
verify.py --rebuild       also reproduce the committed bodies from source
verify.py --register      write the four windows into the registry shard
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
SHARD = ROOT / "research/byte-windows/dep-vendored-alloy-typed-tx-hash.json"
SYMBOL = "10TxHashable7tx_hash"
LABEL = ("alloy-consensus (2.1.1) TxHashable::tx_hash of {ty} (tx_hash_with_type inlined, type byte {b}): "
         "Vec sized by eip2718_encoded_length, eip2718_encode_with_type, keccak256 (sha3-asm); called by the "
         "Signed<{ty}>::hash OnceLock initializer")

BODIES = [  # id, label, start, end, cargo feature, symbol substring, codegen units, type byte
    ["node115-alloy-tx-hash-eip7702-1768190", LABEL.format(ty="TxEip7702", b=4), 0x1768190, 0x1768675, "t7702", SYMBOL, 3, 4],
    ["node115-alloy-tx-hash-eip1559-1769d00", LABEL.format(ty="TxEip1559", b=2), 0x1769d00, 0x176a1e5, "t1559", SYMBOL, 3, 2],
    ["node115-alloy-tx-hash-eip4844-176f0b0", LABEL.format(ty="TxEip4844", b=3), 0x176f0b0, 0x176f596, "t4844", SYMBOL, 2, 3],
    ["node115-alloy-tx-hash-eip2930-176f5a0", LABEL.format(ty="TxEip2930", b=1), 0x176f5a0, 0x176fa86, "t2930", SYMBOL, 2, 1],
]

ALREADY_REGISTERED = {  # same extents registered from another compiled source; reproduced here, not registered again
    0x1768190: "node115-tokio-alloy-fixed-1768190",
    0x1769d00: "node115-tokio-alloy-fixed-1769d00",
}

TYPE_HELPERS = ("rlp_encode_fields", "rlp_encoded_fields_length")  # per-type GOT callees, checked by type name

CONTROLS = (
    "flipped_byte_rejected",
    "truncated_body_rejected",
    "shifted_target_rejected",
    "missing_relocation_rejected",
    "split_operand_binding_rejected",
    "swapped_type_bodies_rejected",
    "wrong_type_byte_rejected",
)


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


def object_functions(path, want):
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
        if row[4] not in want:
            continue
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
    out = []
    for key, _, _, _, feature, _, units, _ in BODIES:
        with tempfile.TemporaryDirectory(prefix="alloy-tx-hash-tg-") as tmp_tg:
            env = dict(os.environ, RUSTFLAGS="", CARGO_TARGET_DIR=tmp_tg, CARGO_INCREMENTAL="0",
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
            subprocess.run(
                ["cargo", "+1.95.0", "rustc", "--release", "--locked", "--quiet", "--features", feature,
                 "--manifest-path", str(PACKET / "harness/Cargo.toml"),
                 "--bin", "alloy_typed_tx_hash", "--", "-C", "save-temps", "-A", "warnings"],
                check=True, env=env)
            found = {}
            for path in sorted((Path(tmp_tg) / "release/deps").glob("alloy_typed_tx_hash-*.o")):
                for k, item in object_functions(path, {feature}).items():
                    require(found.setdefault(k, item) == item, f"Two different candidate bodies for {k}")
            require(set(found) == {key}, f"Missing candidate body {key}")
            out.extend(number_symbols([found[key]]))
    return out


def operands(image, row, relocations):
    """Within one body, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in relocations:
        field = row[2] + r["offset"]
        destination = field + struct.unpack("<i", image.read(field, 4))[0] - r["addend"]
        require(bound.setdefault(r["symbol"], destination) == destination, r["symbol"] + " selects two targets")
    require(len(set(bound.values())) == len(bound), "Two symbols select one target address")
    return {name: hex(va) for name, va in sorted(bound.items())}


def type_name(label):
    return label.split(" of ")[1].split(" ")[0]


def check_operands(image, row, bound):
    """The per-type GOT slots name helpers of the same type and hold a relative relocation."""
    ty = type_name(row[1])
    facts = {}
    for helper in TYPE_HELPERS:
        hits = [k for k in bound if re.search(helper + r"(17h|E|#)", k)]
        require(len(hits) == 1, f"{ty}: operand {helper} found {hits}")
        require(ty + "$u20$as$u20$alloy_consensus" in hits[0], f"{ty}: {helper} names another type")
        slot = int(bound[hits[0]], 16)
        value = image.relative.get(slot)
        require(value is not None, f"{ty}: {helper} slot {slot:x} is not a relative GOT slot")
        facts[helper] = {"slot": hex(slot), "selects": hex(value)}
    return facts


def type_byte(body, row):
    """Offset of the one store of the transaction type byte (mov byte ptr [rax], imm8 = c6 00 ib)."""
    hits = [i for i in range(len(body) - 2) if body[i:i + 2] == bytes.fromhex("c600")]
    require([body[i + 2] for i in hits] == [row[7]], f"{type_name(row[1])}: type byte store differs")
    return hits[0]


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    records, offset = [], 0
    for row, (body, relocations) in zip(BODIES, bodies, strict=True):
        key, label, start, end = row[:4]
        require([r["end"] for r in rows if r["start"] == start] == [end], f"{key} is not one complete FDE")
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result["relocation_qualified"], f"{key} differs outside relocations")
        bound = operands(image, row, relocations)
        records.append({
            "id": key, "label": label, "component": "foundation", "dependency": "vendored-crates",
            "start": start, "end": end, "feature": row[4], "codegen_units": row[6],
            "type_byte_offset": type_byte(body, row), "source_offset": offset,
            "target_body_sha256": digest(target), "source_body_sha256": digest(body),
            "relocations": relocations, "operand_targets": bound,
            "type_helpers": check_operands(image, row, bound), "comparison": result,
        })
        offset += len(body)
    return {
        "schema_version": 1, "packet": PACKET.name,
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
        "records": records,
    }


def load(recorded):
    data = (PACKET / "body.bin").read_bytes()
    require(len(data) == sum(r["end"] - r["start"] for r in recorded["records"]), "body.bin length differs")
    return [(data[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]], r["relocations"])
            for r in recorded["records"]]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, bodies):
    body0, rels0 = bodies[2]  # EIP-4844 0x176f0b0
    row0 = BODIES[2]
    start0, size0 = row0[2], len(body0)
    target0 = image.read(start0, size0)
    split = [dict(r) for r in rels0]
    split[-1]["symbol"] = split[0]["symbol"]
    body3, rels3 = bodies[3]  # EIP-2930, same length, type byte 1
    wrong = bytearray(body0)
    wrong[type_byte(body0, row0) + 2] = 1
    results = (
        not compare(bytes([body0[0] ^ 1]) + body0[1:], target0, rels0)["relocation_qualified"],
        rejected(lambda: compare(body0[:-1], target0, rels0)),
        not compare(body0, image.read(start0 + 16, size0), rels0)["relocation_qualified"],
        not compare(body0, target0, rels0[1:])["relocation_qualified"],
        rejected(lambda: operands(image, row0, split)),
        not compare(body3, target0, rels3)["relocation_qualified"],
        not compare(bytes(wrong), target0, rels0)["relocation_qualified"],
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f"Control failed: {name}")


def windows(recorded):
    rel = PACKET.relative_to(ROOT).as_posix()
    rows = []
    kind = "rustc 1.95.0 ThinLTO build of alloy-consensus 2.1.1, feature {feature}, {codegen_units} codegen units"
    for i, r in enumerate(recorded["records"]):
        if r["start"] in ALREADY_REGISTERED:
            continue
        rows.append({
            "id": r["id"], "label": r["label"], "component": r["component"], "dependency": r["dependency"],
            "target": "node115", "start": r["start"], "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {"path": f"{rel}/body.bin", "encoding": "binary", "offset": r["source_offset"],
                       "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
            "source_kind": kind.format(**r),
            "boundary_basis": "Complete .eh_frame .text FDE and complete compiler function",
            "evidence": f"{rel}/records.json",
            "relocations": {"path": f"{rel}/records.json", "pointer": ["records", i, "relocations"]},
        })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild, then write body.bin and records.json")
    ap.add_argument("--rebuild", action="store_true", help="also reproduce the committed bodies from source")
    ap.add_argument("--register", action="store_true", help="write the windows into the registry shard")
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        bodies = rebuild()
        (PACKET / "body.bin").write_bytes(b"".join(b for b, _ in bodies))
        (PACKET / "records.json").write_text(json.dumps(build_records(image, bodies), indent=2) + "\n")
    recorded = json.loads((PACKET / "records.json").read_text())
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, "Rebuild differs from the committed bodies")
    require(build_records(image, bodies) == recorded, "Recorded comparison differs")
    controls(image, bodies)
    if args.register:
        doc = {"schema_version": 1, "windows": windows(recorded)}
        SHARD.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
        index_path = ROOT / "research/byte-windows.json"
        index = json.loads(index_path.read_text())
        shard = SHARD.relative_to(ROOT).as_posix()
        if shard not in index["shards"]:
            index["shards"].append(shard)
        for name in ("body.bin", "records.json"):
            index["evidence_sha256"][f"{PACKET.relative_to(ROOT).as_posix()}/{name}"] = digest((PACKET / name).read_bytes())
        index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n")
    records = recorded["records"]
    for r in records:
        c, ty = r["comparison"], type_name(r["label"])
        print("PASS {:#x}..{:#x} {}: {} bytes, {} raw-equal, {} relocations, 0 other differences".format(
            r["start"], r["end"], ty, c["bytes"], c["raw_equal_bytes"], len(r["relocations"])))
    total_b = sum(r["comparison"]["bytes"] for r in records)
    total_raw = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    total_rel = sum(len(r["relocations"]) for r in records)
    print(f"PASS {len(records)} FDEs ({total_b} B, {total_raw} raw-equal, {total_rel} relocations), "
          f"{len(CONTROLS)} controls" + (", rebuilt" if args.rebuild else ""))


if __name__ == "__main__":
    main()
