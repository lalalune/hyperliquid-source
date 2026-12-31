"""Select the AbciStateDe bin-arm visit_seq (0x47e33c0) from a build of the RE-008-alt-pair-contexts harness.

select.py OBJDIR   write bodies.bin and census.json (census.py format) for the one window
The window is first-party abci when the node own expected text, a &str in .data.rel.ro that the body
passes to serde_core::de::Error::invalid_length, reads "struct AbciStateDe with 1 element".
"""
import hashlib, importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
START = 0x47e33c0
EXPECTED = b"struct AbciStateDe with 1 element"


def census():
    spec = importlib.util.spec_from_file_location("census_115", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = HERE
    return mod


def expected_strs(t, start, length):
    """&str values the target body loads with lea from .data.rel.ro (pointer relocated, length at +8)."""
    lo, _, n = t.sec[".data.rel.ro"][0:3]
    code, out = t.read(start, length), []
    for i in range(length - 7):
        if code[i] in (0x48, 0x4c) and code[i + 1] == 0x8d and code[i + 2] & 0xc7 == 0x05:
            at = start + i + 7 + struct.unpack_from("<i", code, i + 3)[0]
            if at in range(lo, lo + n) and at in t.rel:
                size = struct.unpack("<Q", t.read(at + 8, 8))[0]
                if size in range(1, 256):
                    out.append(t.read(t.rel[at], size))
    return out


def main(objdir):
    c = census()
    t = c.Target()
    end = t.fde[START]
    assert not c.occupied()(START, end), "already registered"
    found = [(o, f) for o, f in c.candidates(t, objdir, "alt_state_decode").get(START, ())]
    assert found, "no harness function equals the target outside its relocation fields"
    obj, fn = found[0]
    counts, bad, _ = c.operand_check(t, obj, fn, START)
    assert not bad, bad
    texts = expected_strs(t, START, end - START)
    assert EXPECTED in texts, texts
    symbol = c.demangle([fn[0]])[0]
    assert "AbciStateDe as serde_core::de::Deserialize" in symbol and "__Visitor" in symbol and "visit_seq" in symbol, symbol
    body, target = fn[1], t.read(START, end - START)
    rows = c.rows_for(fn)
    result = c.byte_progress.compare(body, target, rows)
    assert result["relocation_qualified"]
    w = {"start": START, "end": end, "component": "abci", "dependency": None, "symbol": symbol[:400], "offset": 0,
         "body_sha256": hashlib.sha256(body).hexdigest(), "target_body_sha256": hashlib.sha256(target).hexdigest(),
         "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
         "expected_text": EXPECTED.decode(),
         "relocations": [{k: v for k, v in r.items() if k != "symbol"} for r in rows]}
    (HERE / "bodies.bin").write_bytes(body)
    doc = {"target_sha256": c.SHA, "crate": "alt_state_decode", "windows_total": 1, "bytes_total": end - START,
           "raw_equal_bytes": w["raw_equal_bytes"], "unique_bodies": 1, "not_selected": {}, "windows": [w]}
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
    print(hex(START), hex(end), end - START, "B raw-equal", w["raw_equal_bytes"], "operands", w["operands"])
    print("expected text", EXPECTED.decode())
    print("symbol", symbol[:300])


if __name__ == "__main__":
    main(sys.argv[1])
