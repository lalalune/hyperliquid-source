#!/usr/bin/env python3
"""Rebuild source variants of the JsonRpcResult deserializer harness and report which node 115
windows stay relocation-qualified (Refs 3922). MIT."""
import shutil, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from byte_progress import compare  # noqa: E402


def edit(pairs):
    def apply(h):
        f = h / "src" / "main.rs"
        s = f.read_text()
        for a, b in pairs:
            if a not in s:
                raise SystemExit("variant edit target missing: " + a)
            s = s.replace(a, b)
        f.write_text(s)
    return apply


# Also rebuilt by the final harness but not claimed by this packet: dependency generics with callers
# outside the evm-rpc cluster, or already registered (0x16fd8b0).
UNCLAIMED = [
    (0x16FD260, 0x16FD8A7, "deserialize_any17h0bfab048258cf1bf", "ContentRefDeserializer::deserialize_any::<serde_json ValueVisitor>"),
    (0x1700D90, 0x1700EFD, "8from_str17h794a3af869c8daee", "serde_json::from_str::<Value>"),
    (0x16FD8B0, 0x16FDB94, "deserialize_any17h26bdf455d55789a4", "ContentRefDeserializer::deserialize_any, B256 field visitor (already registered)"),
]


VARIANTS = {
    "final": lambda h: None,
    # Swap the placeholder outer fields: the claimed windows do not depend on them.
    "outer_id_value": edit([("        pub jsonrpc: String,\n        pub id: u64,\n", "        pub id: serde_json::Value,\n")]),
    # Deserialize JsonRpcResult directly instead of through serde(flatten).
    "no_flatten": edit([("    pub fn parse_resp(b: &[u8]) -> Result<JsonRpcResponse, serde_json::Error> {", "    pub fn parse_resp(b: &[u8]) -> Result<JsonRpcResult, serde_json::Error> {")]),
    # JSON-RPC error code as i32 instead of i64.
    "code_i32": edit([("pub code: i64,", "pub code: i32,")]),
}


def run(name):
    data = verify.BINARY.read_bytes()
    secs = verify.sections(data)
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp) / "harness"
        shutil.copytree(PACKET / "harness", h, ignore=shutil.ignore_patterns("target"))
        VARIANTS[name](h)
        found = verify.build(h, [u[2] for u in UNCLAIMED])
    out = []
    for start, end, key, typ, callers, note in verify.WINDOWS:
        got = verify.pick(found, key)
        if isinstance(got, str):
            out.append("%s:%s" % (hex(start), got))
            continue
        code, rels = got
        tgt = verify.va_bytes(data, secs, start, end - start)
        rd = [dict(offset=r[0], type=r[1], addend=r[2], width=4) for r in rels]
        ok = len(code) == len(tgt) and compare(code, tgt, rd)["relocation_qualified"]
        out.append("%s:%dB%s" % (hex(start), len(code), "=ok" if ok else "!=%dB" % len(tgt)))
    print("variant %-15s %s" % (name, " ".join(out)))
    if name == "final":
        for start, end, key, what in UNCLAIMED:
            got = verify.pick(found, key)
            if isinstance(got, str):
                print("unclaimed %s %s %s" % (hex(start), got, what))
                continue
            code, rels = got
            tgt = verify.va_bytes(data, secs, start, end - start)
            rd = [dict(offset=r[0], type=r[1], addend=r[2], width=4) for r in rels]
            ok = len(code) == len(tgt) and compare(code, tgt, rd)["relocation_qualified"]
            print("unclaimed %s %dB %s %s" % (hex(start), len(code), "relocation-qualified" if ok else "differs", what))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)
