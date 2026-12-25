"""RE-008 #3926. The publisher of the execution state with its snapshot inlined, 0x4dfe6d0, as a whole #115 FDE.

Uses the checks of the peer supervisor packet with the tables below: stored body, two clean offline builds, corruptions of
the body and operands, and source edits that must not match. --write refreshes the stored files.
Nothing captured or built is run.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("peer_supervisor", HERE.parent / "RE-008-node115-c3926-peer-supervisor/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

base.HERE = HERE
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x4dfe6d0, 4777, "publisher of the execution state", r"^_ZN4exec9publisher9Publisher7publish17h")]
STATE = "node/src/consensus/execution_state.rs"
base.tcp.LOCATIONS = base.LOCATIONS = {  # three lock scopes, the shared store, the histogram
    0x649cce0: (STATE, 128, 34), 0x649ccf8: (STATE, 138, 29), 0x649cd10: (STATE, 139, 30), 0x649cd28: (STATE, 153, 30), 0x649cd40: (STATE, 155, 30),
}
base.TEMPLATES = {}
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"8Timespec3now", 0x5c842e0), (r"8Timespec12sub_timespec", 0x5c84210), (r"3env3now", 0x64e0990),
    (r"3env6Ticker3due", 0x64e0008), (r"5locks5scope #1$", 0x4f207d0), (r"5locks5scope #2$", 0x4f1a940),
    (r"5locks5scope #3$", 0x4f1cfb0), (r"3env5peers", 0x64e5bf0), (r"3env7compute", 0x64e7408),
    (r"btree\.\.map\.\.Iter.*9next_back #1$", 0x514e3c0), (r"btree\.\.map\.\.Iter.*9next_back #2$", 0x514e680),
    (r"BTreeSet.*FromIterator.*9from_iter", 0x5347470), (r"BTreeMap.*FromIterator.*9from_iter", 0x5160b30),
    (r"L1Map.*FromIterator.*9from_iter", 0x4d55e30), (r"SpecFromIter.*9from_iter", 0x5ba41c0), (r"8grow_one #1$", 0x64e74e8),
    (r"8grow_one #2$", 0x64e74f8), (r"4node7project", 0x64e74f0), (r"8dedup_by", 0x5b2d510), (r"9shrink_to", 0x58046d0),
    (r"4exec4view4view", 0x57e71b0), (r"9call_once #1$", 0x53d7b00), (r"9call_once #2$", 0x53d7bf0),
    (r"15try_allocate_in", 0x43bd780), (r"5locks14Watch.*4send", 0x5ab1c00), (r"mpsc4list.*4push", 0x581aeb0),
    (r"9Histogram7observe", 0x64e1010), (r"25insertion_sort_shift_left", 0x53ec830), (r"14driftsort_main", 0x64e8050),
    (r"7raw_vec12handle_error", 0x64df498), (r"BTreeMap.*4drop", 0x5242510),
    (r"drop_in_place\$LT\$exec\.\.Snapshot\$GT\$ #1$", 0x5a52040),
    (r"drop_in_place\$LT\$exec\.\.Snapshot\$GT\$ #2$", 0x4df9c30), (r"drop_in_place\$LT\$env\.\.Computed", 0x4df7d90),
    (r"drop_in_place.*Option.*l1_map\.\.L1Map", 0x4debeb0),
    (r"drop_in_place\$LT\$alloc\.\.vec\.\.Vec\$LT\$\$LP\$u64\$C\$node", 0x4deb650),
    (r"drop_in_place\$LT\$alloc\.\.vec\.\.Vec\$LT\$\$LP\$u64\$C\$alloc", 0x4dee900),
    (r"drop_in_place\$LT\$\$LP\$u64\$C\$node\.\.Projection", 0x4de7c20), (r"^memcpy", 0x64df508),
    (r"^_rjem_sdallocx", 0x64df4a0), (r"7process5abort", 0x64e02e8), (r"panic_in_cleanup", 0x64df4c0),
    (r"^_Unwind_Resume", base.RESUME),
)]
PUB, MAP = "exec/publisher.rs", "bl/l1_map.rs"
SEEN = "/// Scaffolding: the dead second caller. Which one #115 has is not known.\npub fn unused(state: &State, viewer: &Address) -> L1Map<Address, Entry> { seen(state, viewer) }\n"
# One group of edits per control. Each must change the function.
base.CONTROLS = {
    "a chain of three variants": [("bl/lib.rs", "pub enum Chain { A, B }", "pub enum Chain { A, B, C }")],
    "one caller of the peer entries": [(PUB, SEEN, "")],
    "the viewer borrowed by the lookup": [
        (PUB, "entries(state, *viewer)", "entries(state, viewer)"), ("exec/view.rs", "state: &'a State, peer: Address)", "state: &'a State, peer: &Address)"),
        ("exec/view.rs", "near(v, &peer)", "near(v, peer)")],
    "the sorted rows not moved": [(MAP, "        let rows = rows;\n", "")],
    "the message not moved into the counted send": [("exec/channel.rs", "ManuallyDrop::into_inner(ManuallyDrop::new(item))", "item")],
    "the addresses returned from both arms": [("seats/list.rs", "    let mut out = Vec::new();\n    if let Some(rows) = rows { out = rows.iter().map(|row| row.place).collect(); }\n    out\n",
                                               "    match rows { Some(rows) => rows.iter().map(|row| row.place).collect(), None => Vec::new() }\n")],
}

if __name__ == "__main__":
    base.main()
