"""RE-002 (11389): rmp-serde 1.3.0 SerializeStruct::serialize_field bodies of Alloy types with const-hex 1.14.1.

The harness is the RE-002-node115-deps-wave-alloy-serde probe (Alloy 2.1.1 / alloy-primitives 1.7.3 types through
rmp-serde and serde_json, ThinLTO), built with all seven of its features, codegen-units 64, and const-hex 1.14.1
instead of 1.20.0: RE-002-node115-data-objects/versions.tsv fits only const-hex 1.14.0 or 1.14.1 to node 115.
const-hex 1.14 serializes bytes as serialize_str(&encode_prefixed(..)) (a String), 1.20 writes into a stack buffer.
The census (RE-002-i3929-pair-store-json-seq framework) compares every rebuilt rmp_serde Compound serialize_field
symbol with every node 115 .text FDE of the same length that has no registered window:
--generate DEPS, --verify, --verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_alloy_hex14", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-alloy-hex14-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
CRATE = "hl_i11389_alloy_hex14"
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = [CRATE]
census.SEQ = re.compile(r"^_ZN93_\$LT\$rmp_serde\.\.encode\.\.Compound\$LT\$W\$C\$C\$GT\$\$u20\$as\$u20\$"
                        r"serde_core\.\.ser\.\.SerializeStruct\$GT\$15serialize_field17h[0-9a-f]{16}E")


def templates(deps):
    """Like the framework, but over the ThinLTO objects of the alloy_codecs binary that hold the library code."""
    out = {}
    objects = sorted(p for p in sorted(deps.glob(f"*.{CRATE}.*.rcgu.o")) if p.read_bytes()[:4] == bytes([127, 69, 76, 70]))
    if not objects:
        raise SystemExit(f"no objects for {CRATE} in {deps}")
    funcs = [f for o in objects for f in census.functions(o.read_bytes())]
    by_name = {n: (b, r) for n, b, r in funcs}
    for name, body, rels in funcs:
        if not census.SEQ.match(name) or any(k not in (2, 4, 9, 41, 42) for _, k, _, _ in rels):
            continue
        fixed = census.fixed_bytes(body, rels)
        key = (bytes(body[i] for i in fixed), tuple(r[:3] for r in rels))
        calls = [(off, callee) for off, kind, _, callee in rels if kind == 4]
        out.setdefault(key, []).append((CRATE, name, body, rels, fixed, calls, by_name))
    return out


census.templates = templates
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0]
BYTES = ("rmp-serde 1.3.0 Compound<Vec<u8>,C>::serialize_field(extraData, &alloy_primitives::Bytes) of the Alloy "
         "Header writer at 0x432b5b2: key inlined, value hex String via const-hex 1.14 encode_prefixed when "
         "human-readable, else bin (%#x)")
OPTION = ("rmp-serde 1.3.0 Compound<W,C>::serialize_field::<Option<alloy_primitives::FixedBytes<N>>> (key in registers; "
          "Some -> FixedBytes::serialize, None -> nil) (%#x)")


def label(record):
    callees = " ".join(c["callee"] for c in record["calls"])
    return (OPTION if "FixedBytes" in callees else BYTES) % record["start"]


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w in delta["windows"]:
        w["label"] = label(next(r for r in records if r["start"] == w["start"]))
        w["component"] = "foundation"
        w["dependency"] = "vendored-crates"
        w["dependency_identity"] = "vendored-crates:rmp-serde"
        w["source_kind"] = ("published-crate rebuild: rustc 1.95.0 rmp-serde 1.3.0, alloy-primitives 1.7.3, "
                             "const-hex 1.14.1 (ThinLTO, codegen-units 64)")
        w["boundary_basis"] = ("Complete node #115 .text FDE; same length and equal bytes outside the RELA fields of "
                               "the rebuilt symbol; direct callees named in census.json")
    return delta


BASE_DELTA = census.build_delta
verify, generate, sha, Node = census.verify, census.generate, census.sha, census.Node

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    a = parser.parse_args()
    generate(a.generate) if a.generate else verify(a.rebuild)
