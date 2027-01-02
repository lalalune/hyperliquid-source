"""RE-001 #3906 static comparison of the lock surrounding an RPC store update."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path[:0] = ["research/work-items/RE-001-node115-foundation-lock-sender-scope", "tools"]
import rebuild as lock
from vaults_registry_i3925 import load, upsert_windows

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
START, END = 0x4f0f310, 0x4f0fcd9
PAYLOAD, DETAIL = 0x4fbb300, 0x4f34080


def digest(data):
    return sha256(data).hexdigest()


def cfi(directory, symbol):
    matches = []
    for path in (directory / "scope").glob("driver.driver.*-cgu.*.rcgu.o"):
        obj = lock.Object(path)
        section = obj.names.index(".eh_frame")
        fields = obj.relocations(section)
        for off, kind, addend, name in fields:
            if name != ".text." + symbol:
                continue
            if not ((kind, addend) == (2, 0)):
                raise AssertionError()
            if not ((off + 9, 2, 0, ".gcc_except_table." + symbol) in fields):
                raise AssertionError()
            frame = obj.content(section)[off-8:]
            if not (struct.unpack_from("<I", frame)[0] == 104):
                raise AssertionError()
            if not (struct.unpack_from("<IB", frame, 12) == (END-START, 4)):
                raise AssertionError()
            matches.append(frame[21:108])
    result, = matches
    return result


def caller(target):
    start, site = 0x4faf9c0, 0x4fafd99
    code = target.body(start)
    p = site - start
    if not (code[p-2:p+1] == b"\x31\xd2\xe8"):
        raise AssertionError()
    if not (site + 5 + struct.unpack_from("<i", code, p+1)[0] == START):
        raise AssertionError()
    if not (code[p-14:p-11] == b"\x48\x8d\x0d"):
        raise AssertionError()
    loc = site - 7 + struct.unpack_from("<i", code, p-11)[0]
    if not (loc == 0x649f9d8):
        raise AssertionError()
    size, line, column = struct.unpack("<QII", target.read(loc+8, 16))
    path = target.read(target.relative[loc], size)
    if not ((path, line, column) == (b"node/src/consensus/rpc.rs", 172, 22)):
        raise AssertionError()
    print("caller", hex(site), code[p-47:p+5].hex(), path.decode(), line, column)


def controls(directory, target, code, rows, table, data, relocations):
    for mode, expected in [("half", [2441]), ("larger", [2460, 2484])]:
        _, other, fields, _, _ = lock.extract(directory / mode)
        if not (len(other) == len(code)):
            raise AssertionError()
        if not ([r[:3] for r in fields] == [r[:3] for r in rows]):
            raise AssertionError()
        changes = [i for i, (a, b) in enumerate(zip(code, other)) if a != b]
        if not (changes == expected):
            raise AssertionError()
        print(mode, [(i, code[i], other[i]) for i in changes], digest(other))
        if not (not lock.registry_compare(other, target.body(START), relocations)["relocation_qualified"]):
            raise AssertionError()
    masked = code[:-1] + bytes([code[-1] ^ 1])
    if not (lock.compare(target, START, masked, rows, table, data)[3]["relocation_qualified"]):
        raise AssertionError()
    print("final displacement byte ignored by relocation comparison")
    for offset in [0, 2430, 2499]:
        mutated = bytearray(code)
        mutated[offset] ^= 1
        try:
            lock.compare(target, START, bytes(mutated), rows, table, data)
        except ValueError:
            continue
        raise AssertionError(offset)
    # Change only the second payload operand to another valid FDE start.
    saved = target.body
    changed = bytearray(saved(START))
    struct.pack_into("<i", changed, 2102, DETAIL - (START + 2106))
    target.body = lambda start: bytes(changed) if start == START else saved(start)
    try:
        lock.compare(target, START, code, rows, table, data)
    except ValueError as exc:
        if not ("two places" in str(exc)):
            raise AssertionError()
    else:
        raise AssertionError("accepted a changed payload")
    finally:
        target.body = saved
    print("entry, cleanup, final call opcode and redirected second payload rejected")


def coordinates(op):
    return tuple(op.get(k) for k in ("kind", "destination", "slot", "imported", "tls_offset"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("checks require assertions")
    target = lock.Target()
    fde = target.fdes[START]
    if not ((fde["section"], fde["end"]) == (".text", END)):
        raise AssertionError()
    print("node115", lock.SHA, fde)
    caller(target)
    first = lock.extract(args.directory / "first")
    if not (first == lock.extract(args.directory / "repeat")):
        raise AssertionError()
    name, code, rows, table, data = first
    body, fields, operands, stats = lock.compare(target, START, code, rows, table, data)
    prior = json.loads((lock.HERE / "records.json").read_bytes())
    if not (prior["target_sha256"] == lock.SHA):
        raise AssertionError()
    shared = {coordinates(op) for op in prior["records"][0]["operands"]}
    extra = [op["offset"] for op in operands if coordinates(op) not in shared]
    if not (extra == [143, 2102, 2455]):
        raise AssertionError(extra)
    print("operands absent in 0x4f1c5a0 by kind and destination", extra)
    instructions = cfi(args.directory / "first", name)
    if not (instructions == cfi(args.directory / "repeat", name)):
        raise AssertionError()
    frame = target.read(fde["fde"], 108)
    if not (struct.unpack_from("<I", frame)[0] == 104 and frame[16] == 4):
        raise AssertionError()
    if not (instructions == frame[21:] and len(table) == 160):
        raise AssertionError()
    print("two builds", name, digest(code), "target", digest(body))
    print("CFI", instructions.hex(), "LSDA", table.hex())
    print("target cleanup", hex(START+2422), body[2422:].hex())
    print("bytes", len(body), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "fields", len(fields), stats["relocation_bytes"])
    payload = []
    for op in operands:
        if op["kind"] == 22:
            if not (op["tls_offset"] == (-0x1180 if "4HELD" in op["symbol"] else -0x488)):
                raise AssertionError()
        if lock.PAYLOAD in op["symbol"]:
            if not (op["destination"] == hex(PAYLOAD)):
                raise AssertionError()
            payload.append(op["offset"])
        if op["offset"] == 2455:
            if not ("Detail" in op["symbol"] and op["destination"] == hex(DETAIL)):
                raise AssertionError()
        if "_rjem_sdallocx" in op["symbol"]:
            if not ((op["slot"], op["destination"]) == ("0x64df4a0", "0x635de30")):
                raise AssertionError()
    if not (payload == [143, 2102] and len(fields) == 81):
        raise AssertionError()
    for dest in [PAYLOAD, DETAIL, 0x4ecd950, 0x5b6f7f0]:
        other = target.body(dest)
        print("callee", hex(dest), len(other), digest(other), other[:32].hex())
    controls(args.directory, target, code, rows, table, data, fields)
    report = dict(target_sha256=lock.SHA, fde=fde, symbol=name, target_body_sha256=digest(body),
                  source_body_sha256=digest(code), exception_table=table.hex(), cfi=instructions.hex(),
                  relocations=fields, operands=operands, constants=data, stats=stats)
    ev, binary = HERE / "record.json", HERE / "body.bin"
    row = dict(id="node115-foundation-rpc-store-lock-4f0f310", component="foundation",
               label="LockId::track with boxed RPC store update, layout probe",
               target="node115", start=START, end=END, target_body_sha256=digest(body),
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=digest(code)),
               source_kind="rustc 1.95.0 ThinLTO lock-snapshot source with opaque operation and nested drop",
               boundary_basis="Complete .text FDE with RPC caller, CFI instructions and LSDA checked",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["relocations"]))
    files = {ev: (json.dumps(report, indent=2)+"\n").encode(), binary: code}
    pins = {str(path): digest(value) for path, value in files.items()}
    registry = load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < END and w["end"] > START]
    if args.register:
        if not (not overlaps or overlaps == [row]):
            raise AssertionError()
        for path, value in files.items():
            path.write_bytes(value)
        upsert_windows([row], shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        if not (overlaps == [row]):
            raise AssertionError()
        if not (all(path.read_bytes() == value for path, value in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()


if __name__ == "__main__":
    main()
