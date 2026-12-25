"""RE-008 #3926. Start of the external-transaction workers 0x5a7c7d0 and drop glue 0x5a3ede0 as whole #115 FDEs.

Rechecks the stored bodies, compiles source/ twice offline, each time with an empty CARGO_HOME, and compiles the
source edits that must not match. --write refreshes the stored files. Nothing captured or built is run.
Build, comparison, corruption and unwind checks are those of the outbound worker packet; run from the repository root.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("outbound_worker", HERE.parent / "RE-008-node115-c3926-outbound-worker/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE
base.tcp.FUNCTIONS = base.FUNCTIONS = [  # start, size, role, pattern of the rebuilt symbol
    (0x5a7c7d0, 2992, "start of the external-transaction workers", r"^_ZN4node6server6Server18start_external_txs17h"),
    (0x5a3ede0, 350, "scheduled forwarder drop glue", r"drop_in_place\$LT\$node\.\.channel\.\.scheduled"),
]
base.tcp.LOCATIONS = base.LOCATIONS = {0x6401480: ("base/src/lu.rs", 215, 36)}
base.VTABLE = 0x6401200  # of the closure given to Once: no drop, size 8, align 8, two calls
# Future vtables: label, #115 address, drop glue, poll.
VTABLES = [
    ("vtable, 264 bytes, scheduled forwarder", 0x64b8c40, 0x5a3ede0, 0x5a71040),
    ("vtable, 264 bytes, worker", 0x64b8f00, 0x5a3abe0, 0x5a7d380),
    ("vtable, 152 bytes, worker", 0x64b8f20, 0x5a3ad30, 0x5a7dce0),
]
BYTES = r"\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec"
DUE = r"\$LT\$\$LP\$chrono"
CHAN = r"^_ZN4core3ptr\d+drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\."
ENDS = r"^_ZN4core3ptr\d+drop_in_place\$LT\$net\.\."
base.NAMED = [(re.compile(pattern), address) for pattern, address in [
    *((f"^{re.escape(label)}$", at) for label, at, _, _ in VTABLES),
    (r"^_rjem_malloc #", 0x64df480), (r"^_rjem_mallocx", 0x64df590), (r"^_rjem_sdallocx", 0x64df4a0), (r"^memcpy", 0x64df508),
    (r"RF\$T\$u20\$as\$u20\$core\.\.fmt\.\.Display", 0x5616320), (r"format_inner", 0x64df6e8), (r"handle_alloc_error", 0x64df490),
    (r"15launch_optional", 0x64e1758), (r"11spawn_boxed", 0x15d6730), (r"_ZN4base4INIT", 0x64f03d8), (r"Once4call", 0x64df9f0),
    (r"^external constant #1$", base.VTABLE), (r"^external constant #2$", 0x6401480),
    (r"drop_in_place\$LT\$core\.\.pin\.\.Pin", 0x15dacd0), (r"panic_in_cleanup", 0x64df4c0), (r"^_Unwind_Resume", base.RESUME),
    (r"^_ZN.*start_external_txs.* #1$", 0x5a3ad30), (r"^_ZN.*start_external_txs.* #2$", 0x5a3abe0),
    (r"^_ZN.*node\.\.channel\.\.scheduled", 0x5a3ede0), (r"node\.\.channel\.\.Scheduled", 0x5a3aaf0),
    (ENDS + r"Sender\$LT\$node\.\.server\.\.Task", 0x5a56e20), (ENDS + r"Receiver\$LT\$alloc\.\.vec", 0x5a55820),
    (ENDS + "Receiver" + BYTES, 0x5a555c0), (ENDS + "Sender" + BYTES, 0x5a55620),
    (ENDS + "Receiver" + DUE, 0x5a3bd30), (ENDS + "Sender" + DUE, 0x5a3bd90),
    (CHAN + r"unbounded\.\.UnboundedReceiver" + BYTES, 0x5a5cf00), (CHAN + r"unbounded\.\.UnboundedSender" + BYTES, 0x5a5be80),
    (CHAN + r"unbounded\.\.UnboundedReceiver" + DUE, 0x5a406d0), (CHAN + r"unbounded\.\.UnboundedSender" + DUE, 0x5a40070),
    (CHAN + r"chan\.\.Chan" + BYTES, 0x5a3fac0), (CHAN + r"chan\.\.Chan" + DUE, 0x5a439c0),
    (r"Option\$LT\$tokio\.\.runtime\.\.Timer", 0x5a52490),
    (r"^start: .*drop_slow #1$", 0x64e72c0), (r"^glue: .*drop_slow #1$", 0x64dfdc8), (r"^glue: .*drop_slow #2$", 0x64dfdb8),
    (r"^glue: .*drop_slow #3$", 0x64e4cb8), (r"^glue: .*drop_slow #4$", 0x64e6eb0),
]]
SERVER, CHANNEL = "node/server.rs", "node/channel.rs"
FROM = "        let from = self.address;\n"
# One edit per control. Each must change the start function.
base.CONTROLS = {
    "sender's address read after the first launch": [(SERVER, FROM, ""), (SERVER, '        base::spawn("external_tx_forwarder"', FROM + '        base::spawn("external_tx_forwarder"')],
    "network used before the sender's address": [(SERVER, "check(&(&bytes, &from));\n                check(&&network);", "check(&&network);\n                check(&(&bytes, &from));")],
    "both senders captured field by field": [(SERVER, "links.send(Frame::Plain(bytes.clone()));", "let _ = links.plain.send(Frame::Plain(bytes.clone()));")],
    "forwarder's sender cloned before the name": [(CHANNEL, "    base::spawn_optional(", "    let tx = plain.clone();\n    base::spawn_optional("), (CHANNEL, "        let tx = plain.clone();\n        async", "        async")],
    "name kept until the end": [(CHANNEL, "    base::spawn_optional(named.then(|| format!(\"{label}_forwarder\")).as_deref(),", "    let name = named.then(|| format!(\"{label}_forwarder\"));\n    base::spawn_optional(name.as_deref(),")],
}
plain_operands = base.operands


def operands(elf, table, sec):
    """As in the outbound worker packet, with vtables told apart by size and owner, and `drop_slow` by function."""
    refs, constants = plain_operands(elf, table, sec)
    role = "start" if "start_external_txs" in sec.name else "glue"
    for ref, raw in zip(refs, elf.get_section_by_name(".rela" + sec.name).iter_relocations(), strict=True):
        dest = table.get_symbol(raw["r_info_sym"])
        home = elf.get_section(dest["st_shndx"]) if isinstance(dest["st_shndx"], int) else None
        if home is not None and home.name.startswith(".data.rel.ro"):
            first, *_ = elf.get_section_by_name(".rela" + home.name).iter_relocations()
            symbol = table.get_symbol(first["r_info_sym"])
            owner = symbol.name or elf.get_section(symbol["st_shndx"]).name
            size, align = (int.from_bytes(home.data()[i:i + 8], "little") for i in (8, 16))
            base.require(first["r_offset"] == 0 and align == 8 and "drop_in_place" in owner, "future vtable")
            ref["symbol"] = f"vtable, {size} bytes, " + ("scheduled forwarder" if "scheduled" in owner else "worker")
        elif "drop_slow" in ref["symbol"]:
            ref["symbol"] = f"{role}: {ref['symbol']}"
    return refs, constants


base.operands = operands

if __name__ == "__main__":
    nat = base.Native()
    for label, at, drop, poll in VTABLES:
        size = int(label.split()[1])
        base.require([nat.relative[at], nat.relative[at + 24]] == [drop, poll], "vtable functions")
        base.require(nat.im.read(at + 8, 16) == size.to_bytes(8, "little") + (8).to_bytes(8, "little"), "vtable size")
    base.main()
