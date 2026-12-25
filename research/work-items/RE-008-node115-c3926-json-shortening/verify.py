"""RE-008 #3926. The JSON shortening of the consensus log lines, 0x4ec7b10, 0x543d7a0 and 0x5961e40, as whole #115 FDEs.

Uses the checks of the peer supervisor packet with the tables below: stored bodies, two clean offline builds, corruptions of
the bodies, operands and constants, and source edits that must not match. --write refreshes the stored files.
Nothing captured or built is run.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("peer_supervisor", HERE.parent / "RE-008-node115-c3926-peer-supervisor/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor/"
RAW, CORE = VENDOR + "hashbrown-0.15.2/src/raw/mod.rs", VENDOR + "indexmap/src/map/core.rs"
EMPTY = 0x649d610  # the table without buckets: pointer to its control bytes, then three zeros
KEYS = -0x450  # thread-pointer offset of the hash keys of std
base.HERE = HERE
base.FUNCTIONS = base.tcp.FUNCTIONS = [
    (0x4ec7b10, 1236, "shortening of a value", r"^_ZN4node5liner7shorten17h"),
    (0x543d7a0, 772, "loop that rebuilds an object", r"adapters\.\.map\.\.Map.*Iterator\$GT\$4fold17h"),
    (0x5961e40, 509, "array collected in place", r"^_ZN5alloc3vec16in_place_collect18from_iter_in_place17h"),
]
base.tcp.LOCATIONS = {
    0x649e8b8: (RAW, 2489, 9), 0x649e8e8: (RAW, 1252, 9), 0x649ea60: (RAW, 169, 43), 0x649e978: (CORE, 527, 19), 0x649e9a8: (CORE, 249, 25),
}
base.LOCATIONS = {**base.tcp.LOCATIONS, EMPTY: None}
base.TEMPLATES = {}
VALUE = r"serde_json\.\.value\.\.Value\$GT\$"
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"5liner7shorten", 0x4ec7b10), (r"adapters\.\.map\.\.Map.*4fold", 0x543d7a0), (r"18from_iter_in_place", 0x5961e40),
    (r"5liner10abbreviate", 0x4ec7ff0), (r"IndexMap.*11insert_full", 0x4ef0f40), (r"RawTable.*14reserve_rehash", 0x64e1108),
    (r"RawTable.*16with_capacity_in", 0x4efeeb0), (r"RawVecInner.*11finish_grow", 0x5963650),
    (r"6random.*4KEYS", KEYS), (r"16get_or_init_slow", 0x4e39080), (r"drop_in_place\$LT\$indexmap\.\.map\.\.IndexMap", 0x4e4e020),
    (r"drop_in_place.*InPlaceDstDataSrcBufDrop", 0x5949550), (r"drop_in_place.*in_place_drop\.\.InPlaceDrop\$LT", 0x5958e60),
    (r"_rjem_malloc", 0x64df480), (r"_rjem_sdallocx", 0x64df4a0), (r"7raw_vec12handle_error", 0x64df498),
    (r"24panic_const_add_overflow", 0x64df520), (r"24panic_const_sub_overflow", 0x64df848), (r"panic_in_cleanup", 0x64df4c0),
    (r"^_Unwind_Resume", base.RESUME),
)]
LINER = "node/liner.rs"
COLLECT = "Value::Object(rows.into_iter().map(|(name, value)| (abbreviate(name), shorten(value))).collect())"
# One group of edits per control. Each must change the first function.
base.CONTROLS = {
    "the object extended after Map::with_capacity": [(LINER, COLLECT, """{
            let mut out = serde_json::Map::with_capacity(rows.len());
            out.extend(rows.into_iter().map(|(name, value)| (abbreviate(name), shorten(value))));
            Value::Object(out)
        }""")],
    "the functions exported from their crate": [(LINER, "\nfn abbreviate", "\npub fn abbreviate"), (LINER, "\nfn shorten", "\npub fn shorten")],
    "no second user of the table constructor": [(LINER, "IndexMap::with_capacity(n)", "{ let _ = n; IndexMap::new() }")],
    "the array filled by a loop": [(LINER, "Value::Array(rows.into_iter().map(shorten).collect())",
                                    "{ let mut out = Vec::with_capacity(rows.len()); for row in rows { out.push(shorten(row)); } Value::Array(out) }")],
}
plain_operands = base.operands


def operands(elf, table, sec):
    """As in the peer supervisor packet, with same-named destructors told apart by the function that calls them."""
    refs, constants = plain_operands(elf, table, sec)
    owner = "array" if "from_iter_in_place" in sec.name else "object"
    for ref in refs:
        if re.search(r"drop_in_place\$LT\$" + VALUE + r"|IntoIter.*Drop.*4drop", ref["symbol"]):
            ref["symbol"] = f"{owner}: {ref['symbol']}"
    return refs, constants


base.operands = operands
plain_functions = base.functions


def functions(blobs):
    """One by one. A function that a control edit inlines away has an empty body, which fails the extent check."""
    out, wanted = [], base.FUNCTIONS
    try:
        for row in wanted:
            base.FUNCTIONS = [row]
            try:
                out += plain_functions(blobs)
            except ValueError as error:
                base.require(str(error).endswith("found 0"), str(error))
                out.append((b"", [], {}, None))
    finally:
        base.FUNCTIONS = wanted
    return out


base.functions = functions
base.NAMED += [(re.compile(pattern), address) for pattern, address in (
    (r"^array: .*drop_in_place", 0x5951ca0), (r"^object: .*drop_in_place", 0x56329b0),
    (r"^array: .*IntoIter", 0x59d1c50), (r"^object: .*IntoIter", 0x59d3d30),
)]


class Native(base.Native):
    def __init__(self):
        super().__init__()
        base.require(self.im.read(self.relative[EMPTY], 16) == b"\xff" * 16 and self.im.read(EMPTY + 8, 24) == bytes(24), "empty table")


if __name__ == "__main__":
    base.Native = Native
    base.main()
