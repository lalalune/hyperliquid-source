"""RE-008 #3926. The accept loop of the consensus server, 0x2afa140, as a whole #115 FDE.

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
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x2afa140, 3294, "accept loop of the consensus server", r"^_ZN6server11accept_loop28_.*closure")]
LOOP = "node/src/consensus/server.rs"
base.tcp.LOCATIONS = base.LOCATIONS = {  # the async block, the select!, the look at the firewall statistics
    0x64482f8: (LOOP, 238, 48), 0x6448310: (LOOP, 242, 25), 0x64b8d98: (LOOP, 515, 14),
}
base.TEMPLATES = {0x449278: (b"consensus msg ",)}
SLOW = r"4sync16Arc.*9drop_slow"
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"34panic_const_async_fn_resumed_panic", 0x64e1360), (r"^_rjem_malloc #", 0x64df480), (r"4Pool3new", 0x64e7520),
    (r"18handle_alloc_error", 0x64df490), (r"drop_in_place\$LT\$alloc\.\.sync\.\.ArcInner.*L1Map", 0x2aa8790),
    (r"drop_in_place\$LT\$base\.\.Listener", 0x2abac90), (SLOW + " #1$", 0x64e6f40), (SLOW + " #2$", 0x64e6f20),
    (SLOW + " #3$", 0x64e7208), (SLOW + " #4$", 0x64e6f38), (r"drop_in_place\$LT\$net\.\.Handles\$GT\$ #1$", 0x2ac1fb0),
    (r"drop_in_place\$LT\$net\.\.Handles\$GT\$ #2$", 0x5a56f00), (r"drop_in_place\$LT\$base\.\.Counted\$LT\$alloc", 0x2ac03f0),
    (r"drop_in_place\$LT\$base\.\.Counted\$LT\$\$u5b", 0x2ac1ea0), (r"drop_in_place\$LT\$server\.\.Core", 0x2ab5540),
    (r"drop_in_place\$LT\$\$LP\$server\.\.accept", 0x2aacdb0), (r"drop_in_place\$LT\$server\.\.accept", 0x2a93410),
    (r"drop_in_place\$LT\$base\.\.Conn", 0x2ab9750), (r"drop_in_place\$LT\$base\.\.Pool", 0x2ab9110),
    (r"panic_in_cleanup", 0x64df4c0), (r"^memcpy", 0x64df508), (r"4base4MODE", 0x64f01c0), (r"5admit #1$", 0x29f7780),
    (r"5admit #2$", 0x29f7280), (r"17try_acquire_owned", 0x64e7528), (r"6server5serve", 0x64e7530), (r"4base5scope", 0x4f0e050),
    (r"8Ipv4Addr.*7Display3fmt", 0x64e1068), (r"12format_inner", 0x64df6e8), (r"6server9limit_hit", 0x2d4e080),
    (r"PollFn.*4poll", 0x2cde180), (r"Once4call", 0x64df9f0), (r"9lock_slow", 0x64e01f8), (r"11unlock_slow", 0x64e0f38),
    (r"9panic_fmt", 0x64df6b8), (r"^_Unwind_Resume", base.RESUME),
    (r"^external constant #1$", 0x449278), (r"^external constant #2$", base.VTABLE), (r"^external constant #3$", 0x63fe278),
)]
SERVER, NET = "server/lib.rs", "net/lib.rs"
# One group of edits per control. Each must change the function.
base.CONTROLS = {
    "the handles stored before the name": [(NET, "name: moved(format!(\"consensus msg {ip}\")), ip: moved(ip), stats, net", "name: format!(\"consensus msg {ip}\"), ip, stats, net")],
    "statistics after the handles": [(NET, "ip: Ipv4Addr, stats: Arc<Timed<Firewall>>, net: Handles)", "ip: Ipv4Addr, net: Handles, stats: Arc<Timed<Firewall>>)"),
                                     (SERVER, "Named::new(ip, stats.clone(), net.clone())", "Named::new(ip, net.clone(), stats.clone())")],
    "the accepted value not copied once more": [(SERVER, "std::convert::identity(accepted)", "accepted")],
    "the log guard a temporary of the call": [(SERVER, "                            let held = &mut *refusals.lock();\n", ""), (SERVER, "limit_hit(held, ", "limit_hit(&mut refusals.lock(), ")],
    "the address alive while the permit is matched": [(SERVER, "let permit = pool.try_acquire_owned(&addr.ip());\n                    match permit {", "match pool.try_acquire_owned(&addr.ip()) {")],
    "the refusal in niche order": [("base/lib.rs", "#[repr(C)]\npub struct Refusal", "pub struct Refusal")],
}

if __name__ == "__main__":
    base.main()
