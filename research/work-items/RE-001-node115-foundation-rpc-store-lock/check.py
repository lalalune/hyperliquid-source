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


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 | RPC store update lock at 0x4f0f310', '', 'Foundation, Linux x86-64 node #115 only, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference tree d683f70021730c49f0e7d36a35607805d9c864c4. Static comparison of', 'one complete LockId::track instance. The RPC operation and nested destructor', 'are opaque in this build. No gate change.', '', '## Which capture is dropped when tracking fails?', '', 'The [dispatch evidence](../RE-001-node115-rpc-store-update-dispatch/worker.gnu.txt)', 'shows the call at ELF VA 0x4fafd99 in 0x4faf9c0. It clears EDX, passes RSI', 'pointing at four words on the stack and loads the caller Location at', '0x649f9d8 into RCX. Following the relative relocation yields', "`node/src/consensus/rpc.rs:172:22`. The target's four diagnostic Locations", 'in [record.json](record.json) are in `base/src/lock_id.rs` at 73:43,', '98:27, 108:43 and 115:74, consistent with the foundation owner evidence.', '', 'The .text FDE spans [0x4f0f310, 0x4f0fcd9). Its tracking bypass tail-jumps', 'to 0x4fbb300, also called on the tracked path. The cleanup at 0x4f0fc86', 'loads the pointer at capture +16. A zero first word skips freeing the', 'buffer. Otherwise the pointer at +8 in that allocation and the first word', 'shifted left five are passed to 0x635de30 via 0x64df4a0. In either case the', 'code passes the allocation plus 24 to 0x4f34080. The two outer deallocation', 'sites both pass 376, including the cleanup after that destructor unwinds.', '[offline.log](offline.log) retains the caller setup, cleanup bytes, callee', 'prefixes, FDE, CFI and exception data.', '', '[scope.rs](scope.rs) models a Box containing a Vec of 32-byte elements', 'and a 352-byte tail with a fallible destructor. The dispatch record associates', 'this branch with the block-hash store. The stride alone does not identify', 'the element, and the tail size includes possible padding. The two references,', 'caller pointer and opaque drop are ABI witnesses. The actual record type,', 'nested ownership and RPC body remain open.', '', '## Build and checks', '', 'Run at the repository root with Linux x86-64 Rust 1.95.0, Python 3,', 'GNU sed and the cached dependencies of foundation-occurrences and', 'foundation-pool (both Cargo.lock files used offline). Only the compiler', 'and analysis scripts run. Neither node nor probe executes.', '', '```sh', 'p=research/work-items/RE-001-node115-foundation-rpc-store-lock', 'out=work/re001-rpc-store-lock', 'bash "$p/build.sh" "$out"', 'python3 -B "$p/check.py" "$out" > "$out/replay.log"', 'cmp "$p/offline.log" "$out/replay.log"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', '```', '', '[build.sh](build.sh) uses the [sender probe](../RE-001-node115-foundation-lock-sender-scope/sources.py)', 'to generate the integrated lock-snapshot source and driver. It replaces', 'the sender scope with this capture and omits the owned String call. Keeping', 'that call in the exploratory boxed probe outlined the tracking logic', '(537 bytes). The pinned comparison uses opt-level 3, checked arithmetic,', 'PIC rate rlib with 16 units, two driver units and ThinLTO. The first and', 'repeat rustc runs agree on symbol, bytes, fields, data, LSDA and CFI.', 'Only the post-ThinLTO scope is retained in body.bin.', '', '* 1/1 relocation-qualified, 0/1 raw-equal. 2,177/2,505 bytes equal raw.', '  All 2,157 bytes outside the 81 four-byte fields and eight checked', '  three-byte GOTTPOFF instruction rewrites agree. All 160 LSDA bytes and', '  all 87 FDE instruction bytes agree. The CIE and linked frame pointers', '  are outside this comparison.', '* [check.py](check.py) reuses the sender ELF reader and resolver. It', '  checks relative slots, imports, consistent repeated symbols, diagnostic', '  source tokens and constant contents excluding pointer fields. HELD and', '  Rayon offsets are -0x1180 and -0x488. 78 operands share relocation kind', '  and destination with that packet. The exceptions are offsets 143 and', '  2102 to 0x4fbb300 and 2455 to 0x4f34080. Redirecting just the second', '  operation to the destructor passes a displacement mask but fails the', '  repeated-symbol check. Matching destinations leave callee bodies open.', '* Halving only the Vec stride changes offset 2441 from 5 to 4. Adding a', '  word to the tail changes offsets 2460 and 2484 from 120 to 128. Both', '  controls retain the extent and field positions and fail the comparison.', '  Entry, cleanup and last call opcode mutations fail. The last byte itself', '  belongs to a RELA field, so its object placeholder mutation passes.', '', 'No claim about linker layout, complete relocations, vtables, runtime', 'behavior or whole-ELF identity. Next follow the cleanup at 0x4f34080', 'through its 0x4f33110 and 0x51dda90 calls to constrain the tail variants.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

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
            assert (kind, addend) == (2, 0)
            assert (off + 9, 2, 0, ".gcc_except_table." + symbol) in fields
            frame = obj.content(section)[off-8:]
            assert struct.unpack_from("<I", frame)[0] == 104
            assert struct.unpack_from("<IB", frame, 12) == (END-START, 4)
            matches.append(frame[21:108])
    result, = matches
    return result


def caller(target):
    start, site = 0x4faf9c0, 0x4fafd99
    code = target.body(start)
    p = site - start
    assert code[p-2:p+1] == b"\x31\xd2\xe8"
    assert site + 5 + struct.unpack_from("<i", code, p+1)[0] == START
    assert code[p-14:p-11] == b"\x48\x8d\x0d"
    loc = site - 7 + struct.unpack_from("<i", code, p-11)[0]
    assert loc == 0x649f9d8
    size, line, column = struct.unpack("<QII", target.read(loc+8, 16))
    path = target.read(target.relative[loc], size)
    assert (path, line, column) == (b"node/src/consensus/rpc.rs", 172, 22)
    print("caller", hex(site), code[p-47:p+5].hex(), path.decode(), line, column)


def controls(directory, target, code, rows, table, data, relocations):
    for mode, expected in [("half", [2441]), ("larger", [2460, 2484])]:
        _, other, fields, _, _ = lock.extract(directory / mode)
        assert len(other) == len(code)
        assert [r[:3] for r in fields] == [r[:3] for r in rows]
        changes = [i for i, (a, b) in enumerate(zip(code, other)) if a != b]
        assert changes == expected
        print(mode, [(i, code[i], other[i]) for i in changes], digest(other))
        assert not lock.registry_compare(other, target.body(START), relocations)["relocation_qualified"]
    masked = code[:-1] + bytes([code[-1] ^ 1])
    assert lock.compare(target, START, masked, rows, table, data)[3]["relocation_qualified"]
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
        assert "two places" in str(exc)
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
    assert (fde["section"], fde["end"]) == (".text", END)
    print("node115", lock.SHA, fde)
    caller(target)
    first = lock.extract(args.directory / "first")
    assert first == lock.extract(args.directory / "repeat")
    name, code, rows, table, data = first
    body, fields, operands, stats = lock.compare(target, START, code, rows, table, data)
    prior = json.loads((lock.HERE / "records.json").read_bytes())
    assert prior["target_sha256"] == lock.SHA
    shared = {coordinates(op) for op in prior["records"][0]["operands"]}
    extra = [op["offset"] for op in operands if coordinates(op) not in shared]
    assert extra == [143, 2102, 2455], extra
    print("operands absent in 0x4f1c5a0 by kind and destination", extra)
    instructions = cfi(args.directory / "first", name)
    assert instructions == cfi(args.directory / "repeat", name)
    frame = target.read(fde["fde"], 108)
    assert struct.unpack_from("<I", frame)[0] == 104 and frame[16] == 4
    assert instructions == frame[21:] and len(table) == 160
    print("two builds", name, digest(code), "target", digest(body))
    print("CFI", instructions.hex(), "LSDA", table.hex())
    print("target cleanup", hex(START+2422), body[2422:].hex())
    print("bytes", len(body), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "fields", len(fields), stats["relocation_bytes"])
    payload = []
    for op in operands:
        if op["kind"] == 22:
            assert op["tls_offset"] == (-0x1180 if "4HELD" in op["symbol"] else -0x488)
        if lock.PAYLOAD in op["symbol"]:
            assert op["destination"] == hex(PAYLOAD)
            payload.append(op["offset"])
        if op["offset"] == 2455:
            assert "Detail" in op["symbol"] and op["destination"] == hex(DETAIL)
        if "_rjem_sdallocx" in op["symbol"]:
            assert (op["slot"], op["destination"]) == ("0x64df4a0", "0x635de30")
    assert payload == [143, 2102] and len(fields) == 81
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
        assert not overlaps or overlaps == [row]
        for path, value in files.items():
            path.write_bytes(value)
        upsert_windows([row], shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        assert overlaps == [row]
        assert all(path.read_bytes() == value for path, value in files.items())
        assert all(registry["evidence_sha256"][k] == v for k, v in pins.items())


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
