"""RE-010 #3914. Exercise the two replay guards on real offline compiler output."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

BORROWED = Path(__file__).resolve().parents[1]
VEC = BORROWED.with_name("RE-010-node115-main-agent-serialize-identity")


def reject(why, operation, *args):
    try:
        operation(*args)
    except ValueError as error:
        if why not in str(error):
            raise
        print("rejected", error)
    else:
        raise AssertionError("accepted " + why)


def controls(packet, output):
    mod = runpy.run_path(str(packet / "verify.py"))
    probe = mod["build"](output)
    elf = (output / "release/hl_l1s_maser_bin").read_bytes()
    sections = mod["sections"](elf)
    symbols = mod["symbols"](elf, sections)
    captured = mod["target"]()
    if packet == BORROWED:
        bodies = [p["body"] for p in probe]
        links = [p["links"][0] for p in probe]
        targets = [t["body"] for t in captured]
    else:
        bodies, links, targets = [probe[0]], [probe[1]], [captured[0]]
    print(packet.name, "probe", mod["digest"](elf))
    report = json.loads((packet / "records.json").read_bytes())
    rows = report.get("windows", [report])

    def update(sources):
        # Recompute even the hashes and raw statistics of corrupt inputs.
        for row, source, target in zip(rows, sources, targets, strict=True):
            row["source_body_sha256"] = mod["digest"](source)
            row["comparison"] = mod["compare"](source, target, row["relocations"])

    def replay(sources, calls=links):
        update(sources)
        mod["replay"](packet, report, b"".join(sources), targets, calls)

    replay(bodies)
    for i, (row, body, link) in enumerate(zip(rows, bodies, links, strict=True)):
        print(hex(row["fde"]["start"]))
        origin = link["start"]

        def check(source, table=symbols):
            if packet == BORROWED:
                return mod["check"](mod["FUNCS"][i], source, origin, elf, sections, {}, table)
            return mod["check"](source, origin, elf, sections, table)

        def changed(offset, replacement):
            copies = list(bodies)
            copies[i] = body[:offset] + replacement + body[offset + len(replacement):]
            return copies

        # A conventional target comparison allows these four-byte fields.
        # The replay must still reject corruption of every one.
        for field in row["relocations"]:
            off = field["offset"]
            corrupt = changed(off, bytes([body[off] ^ 1]))
            reason = "probe displacement" if field["type"] == 4 else "difference outside direct calls"
            reject(reason, replay, corrupt)
        reject("source to target comparison", replay, changed(0, bytes([body[0] ^ 1])))
        first, second = sorted(link["calls"])[:2]
        original = link["calls"][first]
        wrong = link["calls"][second]["address"]
        reject("probe call path", check, changed(first, struct.pack("<i", wrong - origin - first - 4))[i])
        forged = dict(symbols)
        forged[original["address"]] = (original["symbol"].replace("3rmp", "3bad"), original["size"])
        reject("probe call path", check, body, forged)

        # Redirect map_len to a real, different map_len instantiation and
        # re-decode the calls. The name alone cannot separate these.
        other = next(va for va, (name, size) in symbols.items()
                     if name.startswith("_ZN3rmp6encode13write_map_len17h") and size != original["size"])
        corrupt = changed(first, struct.pack("<i", other - origin - first - 4))
        calls = deepcopy(links)
        calls[i] = check(corrupt[i])
        reject("probe helper size", replay, corrupt, calls)
        if i == 0 and packet == BORROWED:
            peer = next(va for va, (name, size) in symbols.items() if name.startswith("_ZN3rmp6encode13write_map_len17h")
                        and size == original["size"] and va != original["address"])
            corrupt = changed(first, struct.pack("<i", peer - origin - first - 4))
            calls[i] = check(corrupt[i])
            reject("inconsistent probe callee", replay, corrupt, calls)
        row["rejected_mutations"] += 1
        reject("historical records.json drift", replay, bodies)
        row["rejected_mutations"] -= 1
        update(bodies)
        row["comparison"]["raw_equal_bytes"] += 1
        reject("source to target comparison", mod["replay"], packet, report, b"".join(bodies), targets, links)
        update(bodies)
        row["source_body_sha256"] = "0" * 64
        reject("fresh body digest", mod["replay"], packet, report, b"".join(bodies), targets, links)
        update(bodies)

    # Try corrupt copies of the historical files against the unmodified index.
    root = packet.parents[2]
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / packet.relative_to(root)
        copy.mkdir(parents=True)
        index = "research/byte-windows.json"
        (Path(tmp) / index).write_bytes((root / index).read_bytes())
        for name in ("body.bin", "records.json"):
            original = (packet / name).read_bytes()
            (copy / name).write_bytes(bytes([original[0] ^ 1]) + original[1:])
            reject("registry digest " + name, mod["replay"], copy, report, b"".join(bodies), targets, links)
            (copy / name).write_bytes(original)
    print("passed", packet.name)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(tmp)
        controls(BORROWED, base / "borrowed-build")
        controls(VEC, base / "owned-build")
