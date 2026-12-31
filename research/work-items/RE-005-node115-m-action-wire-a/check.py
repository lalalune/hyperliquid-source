import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "RE-005-i3912-pretty-trailing-stop"))
import census as c

node = c.Image(c.ROOT / "artifacts/node/115/hl-node", c.SHA)
im, start, symbol, raw, rows = c.epoch.candidate(Path(sys.argv[1]), c.NAMES[0])
target = node.body(c.VA)
linked = im.body(start)
assert len(raw) == len(target) == 2667
assert c.arms.compare(raw, linked, rows)["relocation_qualified"]
print("object", c.digest(raw), "node", c.digest(target))
assert c.caller(node,c.VA,True)["site"] == "0x36b1558"
c.caller(im,start,False)
left = c.bindings(node, c.VA, rows, True)
right = c.bindings(im, start, rows, False, left)

def graph(body):
    ins = c.decode(body)
    edges = [i for i in ins if i.mnemonic.startswith("j")]
    heads = sorted({0, *(int(i.op_str, 16) for i in edges),
                    *(i.address+i.size for i in edges)})
    assert set(heads) <= {i.address for i in ins}
    return [(heads.index(i.address+i.size), i.mnemonic, heads.index(int(i.op_str,16))) for i in edges]

import json

assert graph(target) == graph(linked)
print("local branches", len(graph(target)))
for l, r in zip(left, right, strict=True):
    for field in ("literal", "helper", "external"):
        assert l.get(field) == r.get(field)
moved = [(l["offset"], r["offset"]) for l, r in zip(left,right) if l["offset"] != r["offset"]]
print("references", len(rows), "shifted", len(moved), moved)
assert len(moved) == 25
for body in (target, linked):
    assert body[834:849].hex() == "41807d0000742a498b4d104d8b4518"
    assert body[1583:1590].hex() == "c704306e756c6c"
    print("quote", body[1080:1099].hex(), "activation", body[1548:1559].hex())
for offset in (840, 1558):
    changed = bytearray(linked)
    changed[offset] ^= 1
    try:
        result = graph(bytes(changed))
    except AssertionError:
        continue
    assert result != graph(target)
for offset in (834, 1080, 1548, 1586, 2661):
    changed = bytearray(linked)
    changed[offset] ^= 1
    assert not c.arms.compare(raw, bytes(changed), rows)["relocation_qualified"]
for row in rows:
    changed = bytearray(linked)
    k = row["offset"]
    changed[k] ^= 1
    assert c.pc(changed, start, k) != c.pc(linked, start, k)
print("rejected 2 local branch mutations, 5 opcode/data mutations and 61 changed destinations")
diff = [i for i,(x,y) in enumerate(zip(target,raw,strict=True)) if x != y]
print("raw equal",len(raw)-len(diff),"of",len(raw),"first differences",diff[:12])
packet = here.relative_to(c.ROOT)
candidate = dict(id="node115-aw-pretty-trailing-stop-46d4190", component="action-wire",
    label="Tagged pretty JSON trailingStop with repr(u8) retracement", target="node115",
    start=c.VA, end=c.VA+len(target), target_body_sha256=c.digest(target),
    source=dict(path=str(packet/"body.bin"),encoding="binary",offset=0,length=len(raw),
                body_sha256=c.digest(raw)),
    source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
    boundary_basis="Complete node #115 .text FDE and equal-size post-LTO STT_FUNC. Raw comparison only.",
    evidence=str(packet/"comparison.json"))
import re


def comparison_key(obj):
    # Metadata salts may differ between two otherwise identical rustc builds.
    if isinstance(obj, list):
        return [comparison_key(v) for v in obj]
    if not isinstance(obj, dict):
        return obj
    result = {k: comparison_key(v) for k, v in obj.items()}
    if "symbol" in obj:
        name = re.sub(r"17h[0-9a-f]{16}E(?=\.llvm\.|$)", "17hE", obj["symbol"])
        name = re.sub(r"\.llvm\.[0-9]+$", ".llvm", name)
        result["symbol"] = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", name)
    return result


report = dict(target_sha256=c.SHA, symbol=symbol, target_frame=node.frames[c.VA],
              raw_difference_offsets=diff, shifted_operands=moved, local_edges=graph(target),
              object_relocations=rows)
for name, data in (("body.bin", raw), ("comparison.json", (json.dumps(report, sort_keys=True)+"\n").encode()),
                   ("candidate.json", (json.dumps(candidate,indent=2, sort_keys=True)+"\n").encode())):
    if sys.argv[2:] == ["--record"]:
        (here/name).write_bytes(data)
    if name == "comparison.json":
        Path("work/m-action-wire-a-rebuilt.json").write_bytes(data)
        expected = json.loads((here / name).read_bytes())
        assert comparison_key(expected) == comparison_key(json.loads(data)), name
    else:
        assert (here/name).read_bytes() == data
