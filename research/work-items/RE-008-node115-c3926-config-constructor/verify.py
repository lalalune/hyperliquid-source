"""RE-008 #3926. The constructor of the consensus configuration, 0x24b7920, as a whole #115 FDE.

Uses the checks of the peer supervisor packet with the tables below: stored body, two clean offline builds, corruptions of
the body, operands and constants, and source edits that must not match. --write refreshes the stored files.
Nothing captured or built is run.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("peer_supervisor", HERE.parent / "RE-008-node115-c3926-peer-supervisor/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

CONFIG = "node/src/consensus/config.rs"
RUST = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/"
TITLE = 0x64314d0  # the &str "CONFIGURATION ERROR"
TIMING_SLOT, TIMING = 0x64e5bf8, 0x64fdc1c  # GOT slot and address of a flag, not of a function
base.HERE = HERE
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x24b7920, 4447, "consensus configuration constructor", r"^_ZN4node6Config3new17h[0-9a-f]{16}E$")]
base.tcp.LOCATIONS = {
    0x64314e0: (CONFIG, 29, 17), 0x64314f8: (CONFIG, 45, 25), 0x6431510: (CONFIG, 52, 21), 0x6431528: (CONFIG, 61, 13), 0x6431540: (CONFIG, 68, 66),
    0x63fe278: (RUST + "std/src/sync/once.rs", 219, 20), 0x64304c0: (RUST + "alloc/src/collections/btree/map.rs", 306, 46),
}
base.LOCATIONS = {**base.tcp.LOCATIONS, TITLE: None, base.VTABLE: None}  # also pointers to data that Native and main check
base.TEMPLATES = {}
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"btree.*Iter.*Iterator.*4next", 0x23872a0), (r"4base5Chain6config", 0x64e5be8), (r"BTreeSet.*9from_iter", 0x451d7f0),
    (r"^memcmp", 0x64dfb50), (r"IntoIter.*10dying_next", 0x2447f90), (r"4base4host", 0x64e0b48), (r"_rjem_sdallocx", 0x64df4a0),
    (r"14read_ipv4_addr", 0x167ccb0), (r"^_ZN44_.*RF.*Display.*3fmt", 0x24a7c50), (r"6String.*7Display3fmt", 0x2485330),
    (r"node\.\.Ip\$.*Debug.*3fmt", 0x24b8a80), (r"9panic_fmt", 0x64df6b8), (r"AddrParseError.*7Display3fmt", 0x64e1f90),
    (r"Limited.*Display.*3fmt", 0x2600610), (r"Limited.*Debug.*3fmt #1$", 0x2600890), (r"Limited.*Debug.*3fmt #2$", 0x2600990),
    (r"4base4crit", 0x64e0b18), (r"4node6active", 0x64e5bf0), (r"5btree6search", 0x4d38140), (r"16binary_search_by", 0x57f8e00),
    (r"ARGUMENTS", 0x64f01c0), (r"^memcpy", 0x64df508), (r"_rjem_malloc", 0x64df480), (r"4base6TIMING", TIMING_SLOT),
    (r"6LockId3new", 0x64e1078), (r"13clone_subtree #1$", 0x2468a30), (r"13clone_subtree #2$", 0x2460860),
    (r"VecDeque.*5clone #1$", 0x24f5e70), (r"VecDeque.*5clone #2$", 0x24f6ac0), (r"4base9observers", 0x64e5c00),
    (r"base\.\.Address.*Debug.*3fmt", 0x64e0ae0), (r"node\.\.Validator.*Debug.*3fmt", 0x64e5c08), (r"Once4call", 0x64df9f0),
    (r"18handle_alloc_error", 0x64df490), (r"^external constant #1$", 0x64304c0), (r"13unwrap_failed", 0x64df830),
    (r"7raw_vec12handle_error", 0x64df498), (r"drop_in_place.*base\.\.Observers", 0x24a9f30), (r"drop_in_place\$LT\$node\.\.node_ips", 0x24b3f00),
    (r"panic_in_cleanup", 0x64df4c0), (r"drop_in_place.*base\.\.Warn", 0x24ab4c0), (r"drop_in_place.*base\.\.Alert", 0x24b6c20),
    (r"LockId.*4drop", 0x64e1088), (r"drop_in_place.*ArcInner", 0x24ab6a0), (r"^_Unwind_Resume", base.RESUME),
)]
NODE, LOCK = "node/lib.rs", "node/profiled.rs"
BOUND = '''{
                let lock = ProfiledRwLock::new(node_ips, "node_ips");
                Arc::new(lock)
            }'''
PAIR = "(primary, secondary): (Option<Primary>, Option<Secondary>)"
base.CONTROLS = {
    "the lock not bound before it is shared": [(NODE, BOUND, 'Arc::new(ProfiledRwLock::new(node_ips, "node_ips"))')],
    "the limits as two arguments": [(LOCK, PAIR, "primary: Option<Primary>, secondary: Option<Secondary>"), (LOCK, "(None, None)", "None, None")],
    "the root set searched by reference": [(NODE, "&{ validator.0 }", "&validator.0")],
    "the signer on the left": [(NODE, "address == profile.signer", "profile.signer == address")],
    "the address also required of a root validator": [(NODE, "        if !root {\n", "        {\n")],
    "a root validator's IP address checked": [(NODE, "if !root && Ip(ip) != abci_node_ip", "if Ip(ip) != abci_node_ip")],
    "the first match kept": [(NODE, "if address == profile.signer", "if found.is_none() && address == profile.signer")],
}


class Native(base.Native):
    def __init__(self):
        super().__init__()
        base.require(self.relative[TIMING_SLOT] == TIMING and base.section_of(self, TIMING) == ".data" and self.im.read(TIMING, 1) == b"\1", "timing flag")
        base.require(self.im.read(self.relative[TITLE], 19) == b"CONFIGURATION ERROR" and self.im.read(TITLE + 8, 8)[0] == 19, "title")
        self.im.imports = {**self.im.imports, TIMING_SLOT: "timing flag"}  # the one GOT slot of this function that names data


if __name__ == "__main__":
    base.Native = Native
    base.main()
