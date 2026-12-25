"""RE-002 (11389): rmp-serde 1.3.0 struct-map field writers of the frontend order (keys tif, cloid) whose key is a parameter.

The harness extends the RE-002-i11389-book-order-rmp-fields harness with a frontend-order struct (keys coin side
limitPx sz oid timestamp triggerCondition isTrigger triggerPx children isPositionTpsl reduceOnly orderType origSz
tif cloid) and a second struct with a key c of type Option<H128>, serialized through rmp_serde::to_vec_named
(unmodified rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, primitive-types 0.12.2 with impl-serde 0.4.0,
codegen-units 8). Each out-of-line Compound::serialize_field instance is compared with every uncompared node 115
FDE of the same length (the RE-002-i3929-pair-store-json-seq census): --generate DEPS, --verify,
--verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""

import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_p04_order_fields", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-p04-order-field-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_p04_order_rmp"]
census.SEQ = re.compile(r"^_ZN93_\$LT\$rmp_serde\.\.encode\.\.Compound\$LT\$W\$C\$C\$GT\$\$u20\$as\$u20\$"
                        r"serde_core\.\.ser\.\.SerializeStruct\$GT\$15serialize_field17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0].replace("hl_p04_order_rmp", "harness")

FIELDS = {
    "tif": "Option<Tif> (None writes nil, Some tail-calls the Tif serializer)",
    "cloid": "Option<H128> client order id (Some: impl-serde to_hex_raw into a 34-byte buffer, then write_str)",
}
FRONTEND = "the frontend order serializer 0x25ddab0 (keys coin side limitPx sz oid timestamp triggerCondition isTrigger triggerPx children isPositionTpsl reduceOnly orderType origSz tif cloid)"
CALLER = {
    0x260F420: ("tif", (0x25DB9F9, 0x25DDE4D), "orderbook",
                "the resting-order serializer 0x25db6d0 (key t) and " + FRONTEND + " (key tif)"),
    0x260E230: ("cloid", (0x25DD29A, 0x25DDE7B), "orderbook",
                "the serializer 0x25dd010 (key c; its type is not established) and " + FRONTEND + " (key cloid)"),
}


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta["windows"], records):
        key, sites, component, owner = CALLER[r["start"]]
        w["label"] = ("rmp_serde 1.3.0 Compound::serialize_field (struct map, key passed by the caller), value %s; "
                      "called from %s in %s (0x%x)" % (FIELDS[key], ", ".join("0x%x" % s for s in sites), owner, r["start"]))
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
