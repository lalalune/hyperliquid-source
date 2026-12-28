"""RE-012 #3911. Rebuild three message encoders and place them in node #115.

Prediction never reads the compared function. The shared greeting encoder packet
supplies the placement code and the sibling sites. The last operand of the
outlined encoder 0x58610b0 is placed in the body from the encode-peers packet.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
# Binary, message, start address, caller.
ENCODERS = (
    ("evm-kvs", "EvmKvsMsg", 0x2701050, 0x2AE3DA0),
    ("greeting", "TcpGreeting", 0x27013E0, 0x2B6846E),
    ("request", "GossipRpcRequest", 0x2701770, 0x2B6A65F),
)
SIZE = 901
PEERS = HERE.parent / "RE-012-i3911-tcp-write-encode-peers"
# Start, end, offset in the peers packet, its masked call and a dispatcher clone.
OUTLINED = (0x58610B0, 0x586122F, 2703, 49, 0x4E49FC0)
MALLOC, FREE = 0x64DF480, 0x64DF4A0


def load_shared():
    path = HERE.parent / "RE-012-node115-transport-shared-encode/rebuild.py"
    spec = importlib.util.spec_from_file_location("shared_encode", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sizing_family(im, shared):
    """Two-pass bincode encoders: allocate, test for tag 8 and return tag 8."""
    family = []
    for a, e in im.fde_ends.items():
        if not 200 <= e - a <= 700:
            continue
        body = im.read(a, e - a)
        if b"\x48\xc7\x03\x08\0\0\0" not in body or not re.search(rb"\x83\x7c\x24.\x08", body, re.S):
            continue
        slots = {shared.displacement(a + m.start(), body[m.start():m.start()+6], 2)
                 for m in re.finditer(rb"\xff\x15", body) if m.start() + 6 <= len(body)}
        if {MALLOC, FREE} <= slots:
            family.append(a)
    return sorted(family)


def sized(im, shared):
    """Each pass has both its callers in one wrapper. Take the one without any elsewhere."""
    family = sizing_family(im, shared)
    calls = shared.outside_calls(im, set(family))
    free = [a for a in family if not calls[a]]
    shared.require(len(free) == 1 and all(calls[a] == 2 for a in family if a not in free),
                   "sizing elimination")
    return free[0]


def bind(start, caller):
    """Point a private copy of the shared placement code at another wrapper."""
    shared = load_shared()
    shared.START, shared.END, shared.CALLER = start, start + SIZE, caller
    shared.sized = lambda im: sized(im, shared)
    return shared


def outlined(shared, im):
    """Place the one masked call of the 383-byte encoder by clone elimination."""
    start, end, at, off, seed = OUTLINED
    shared.START, shared.END = start, end
    size = im.fde_ends[seed] - seed
    body = im.read(seed, size)
    family = sorted(a for a, e in im.fde_ends.items() if e - a == size
                    and sum(x != y for x, y in zip(im.read(a, size), body)) < 80)
    calls = shared.outside_calls(im, set(family))
    free = [a for a in family if not calls[a]]
    shared.require(len(free) == 1 and all(calls[a] == 1 for a in family if a not in free),
                   "dispatcher elimination")
    source = (PEERS / "placed.bin").read_bytes()[at:at+end-start]
    shared.require(source[off-1:off+4] == b"\xe8" + bytes(4), "masked call")
    placed = source[:off] + (free[0] - (start + off + 4)).to_bytes(4, "little", signed=True) + source[off+4:]
    target = im.read(start, end - start)
    shared.require(im.exact_fde(start) == (start, end), "outlined FDE")
    return placed, dict(
        start=start, end=end, callee=free[0], dispatchers=family, source_sha256=shared.sha(source),
        target_body_sha256=shared.sha(target), placed_sha256=shared.sha(placed),
        comparison=shared.compare(placed, target, []))


def capture(shared, directory, binary):
    units = shared.Units(directory, binary)
    name, = (n for n in units.all if n.startswith("_ZN9net_utils3tcp5write6encode"))
    obj, name, section, source = units.func(None, (name, "", 0, 0, 0))
    refs, arms = [], []
    for off, kind, addend, (symbol, sec, value, _, _) in obj.rela(section):
        refs.append(dict(offset=off, kind=kind, addend=addend, symbol=shared.stable(symbol)))
        if off == shared.TABLE:
            for pos, k, a, (_, dest, v, _, _) in obj.rela(sec):
                shared.require(pos == 4 * len(arms) and k == 2 and dest == section, "table PC32")
                arms.append(v + a - pos)
    shared.require(len(arms) == 8, "cleanup arms")
    # The destructor shape comes from the shared packet's registered object.
    old = json.loads((shared.HERE / "records.json").read_text(encoding="utf-8"))["object"]["destructor"]
    return source, dict(symbol=shared.stable(name), relocations=refs, cleanup_offsets=arms,
                        destructor=old)


def replay(directory=None, write=False):
    paths = [HERE / n for n in ("rebuilt.hex", "placed.hex", "records.json")]
    sources, placed, rows = b"", b"", []
    old = None if write else json.loads(paths[2].read_text(encoding="utf-8"))["records"]
    for i, (binary, message, start, caller) in enumerate(ENCODERS):
        shared = bind(start, caller)
        if directory:
            source, obj = capture(shared, directory, binary)
        else:
            source = bytes.fromhex(paths[0].read_text(encoding="utf-8"))[i*SIZE:(i+1)*SIZE]
            obj = old[i]["object"]
        body, row = shared.build(shared.image(), source, obj)
        shared.require(row["comparison"]["raw_equal"], f"placed code {start:#x}")
        sources += source
        placed += body
        rows.append(dict(binary=binary, message=message, **row))
    body, last = outlined(shared, shared.image())
    shared.require(last["comparison"]["raw_equal"], "placed outlined encoder")
    placed += body
    if write:
        shared.require(directory is not None, "writing requires a rebuild")
        paths[0].write_text(sources.hex() + "\n", encoding="utf-8")
        paths[1].write_text(placed.hex() + "\n", encoding="utf-8")
        paths[2].write_text(json.dumps(
            dict(target_sha256=shared.SHA256, records=rows, outlined=last), indent=1) + "\n", encoding="utf-8")
    saved = json.loads(paths[2].read_text(encoding="utf-8"))
    shared.require(rows == saved["records"] and last == saved["outlined"]
                   and placed == bytes.fromhex(paths[1].read_text(encoding="utf-8"))
                   and sources == bytes.fromhex(paths[0].read_text(encoding="utf-8")), "replay drift")
    return rows + [dict(message="outlined", target_sha256=shared.SHA256, **last)]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for row in replay(args.target_dir, args.write):
        print(HERE.name, row["target_sha256"], row["message"], hex(row["start"]), hex(row["end"]))
        print("object raw", row.get("object_raw_equal_bytes"), "placed", row["comparison"])
