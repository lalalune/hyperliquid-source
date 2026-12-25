"""MIT. RE-006 #3915. TWAP tracking calls and the saved caller state."""
from pathlib import Path
from io import BytesIO
import json
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from balance import plain
from roots import a, c, r, PATHS
import live

HERE = Path(__file__).resolve().parent
PARENT = live.HERE.parent
STATES = [(0, 8), (1, 16), (8, 208), (0x27c, 16), (0x27d, 8),
          (0x27e, 208), (0x30d, 16), (0x30e, 8)]


def decode(t, row, flip=False):
    # Supply only the two compared records at their original relative offsets.
    f = row["frame"]
    base = f["cie"]
    stream = BytesIO()
    stream.write(bytes.fromhex(row["cie"]))
    stream.seek(f["fde"]-base)
    b = bytearray.fromhex(row["linked_fde"])
    assert b[22:24] == bytes.fromhex("d001")
    if flip:
        b[22] ^= 8
    stream.write(b)
    frames = CallFrameInfo(stream, stream.tell(), base, DWARFStructs(True, 32, 8),
                           for_eh_frame=True)
    rec = frames._parse_entry_at(f["fde"]-base)
    assert rec["initial_location"] == f["start"] and rec["address_range"] == 783
    states = []
    for item in rec.get_decoded().table:
        assert item["cfa"].reg == 7
        assert item[16].type == "OFFSET" and item[16].arg == -8
        if item["pc"] >= f["start"] + 8:
            assert item[3].type == "OFFSET" and item[3].arg == -16
        states.append((item["pc"]-f["start"], item["cfa"].offset))
    return states


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=4"
    _, objs = c.build()
    rows = []
    for folder, paths, stride, call in [
            ("account-root", [path[1:] for path in PATHS], 2, 0x1f),
            ("live-tree", [path[:3] for path in live.PATHS], 3, 0x10b)]:
        old = json.loads((PARENT/folder/"comparison.json").read_text())
        assert old["target"] == r.SHA and old["flags"] == c.FLAGS
        for i, (root, va, leaf) in enumerate(paths):
            caller, prior = old["rows"][i*stride:i*stride+2]
            name = prior["symbol"]
            assert any(x[0] == call+1 and x[3].removeprefix(".text.") == name
                       and x[-1] == va for x in caller["fields"])
            row = plain(t, objs, name, va, [leaf, leaf])
            for key in ("target", "raw", "fields", "frame"):
                assert row[key] == prior[key]
            code = bytes.fromhex(row["target"])
            assert code[:29].hex() == "534881ecc00000004889fb488b06488b7e08488b4e104885ff0f843302"
            assert code[29:31] == bytes(2)
            assert code[0xfe:0x123].hex() == (
                "0fb7814602000048ffc848894c246848c74424700000000048894424784889e7488d742468")
            assert code[0x252:0x26d].hex() == "488944245048c74424580000000048894c2460488d7424504889df"
            assert code[0x275:0x27e] == code[-9:] == bytes.fromhex("4881c4c00000005bc3")
            edges = [t.edge(root, call, va)] + [t.edge(va, off, leaf) for off in (0x123, 0x26d)]
            states = decode(t, row)
            assert states == STATES
            bad = decode(t, row, True)
            assert bad[2] == (8, 216) and bad != states
            print(hex(va), "CFA", states, "altered", bad[2])
            row.update(edges=edges, states=states, altered=bad)
            rows.append(row)
    return dict(target=r.SHA, flags=c.FLAGS, rows=rows)


if __name__ == "__main__":
    a.run(compare, HERE)
