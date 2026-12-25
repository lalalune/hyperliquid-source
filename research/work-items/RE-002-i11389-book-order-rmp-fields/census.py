"""RE-002 (11389): rmp-serde 1.3.0 struct-map field writers of the order-book resting order (keys t, c, o).

The harness serializes a resting-order struct with the msgpack keys p n i r O P u t c o through
rmp_serde::to_vec_named (unmodified rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, primitive-types 0.12.2 with
impl-serde 0.4.0, codegen-units 8). Each out-of-line Compound::serialize_field instance is compared with every
uncompared node 115 FDE of the same length (the RE-002-i3929-pair-store-json-seq census): --generate DEPS,
--verify, --verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_book_order_fields", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-bookorder-field-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_book_order_rmp"]
census.SEQ = re.compile(r"^_ZN93_\$LT\$rmp_serde\.\.encode\.\.Compound\$LT\$W\$C\$C\$GT\$\$u20\$as\$u20\$"
                        r"serde_core\.\.ser\.\.SerializeStruct\$GT\$15serialize_field17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0].replace("hl_i11389_book_order_rmp", "harness")

FIELDS = {
    "t": "t = Option<Tif> (order time-in-force; None writes nil, Some tail-calls the Tif serializer)",
    "c": "c = order core (its Serialize is called out of line; harness stand-in type)",
    "o": "o = u64 (rmp write_uint)",
}
BOOK = ("orderbook", "the order-book resting order (keys p n i r O P u t c o)")
RESERVE = ("exchange", "the borrow-lend Reserve (keys T t P pc .. l y o; o = oracle_px), same code as the order key-o writer")
CALLER = {
    0x260E390: (0x25DBFD1, BOOK), 0x44F69E0: (0x4499E36, BOOK), 0x44F83E0: (0x4499DFF, BOOK),
    0x44FA140: (0x4499E1B, BOOK), 0x520C9E0: (0x5194A16, BOOK), 0x520CC50: (0x5194A31, BOOK),
    0x2CE87B0: (0x2BBE706, RESERVE), 0x37BCC50: (0x369E436, RESERVE), 0x5AAFA90: (0x5A09896, RESERVE),
}
KEY_STORE = re.compile(rb"\xc6\x04.\xa1.{0,24}?\xc6\x04.([\x20-\x7e])", re.S)


def key_of(body):
    """The one-letter msgpack key: the byte stored right after the 0xa1 fixstr marker."""
    m = KEY_STORE.search(body)
    if m is None:
        raise ValueError("no inline one-byte key")
    return chr(m.group(1)[0])


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    bodies = (HERE / "bodies.bin").read_bytes()
    for w, r in zip(delta["windows"], records):
        key = key_of(bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
        site, (component, owner) = CALLER[r["start"]]
        w["label"] = ("rmp_serde 1.3.0 Compound::serialize_field (struct map), key %s, called once from 0x%x in the "
                      "serializer of %s (0x%x)" % (FIELDS[key], site, owner, r["start"]))
        w["component"] = component
        w["dependency_identity"] = "vendored-crates:rmp-serde"
        w["source_kind"] = "published-crate rebuild (rustc 1.95.0, rmp-serde 1.3.0, rmp 0.8.14, codegen-units 8)"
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
