"""RE-008 #3926. Rebuild the channels of the consensus tasks, with the values they carry, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent


def packet(batch):
    path = HERE.parent / f"RE-008-node115-consensus-identity-batch-{batch}/verify.py"
    spec = importlib.util.spec_from_file_location(f"batch_{batch}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ends, drops = packet(15), packet(16)
from verify import Object, Target, SHA, ROOT, check, sha

# Build: codegen units of the message crate and of the crate that uses it.
UNITS = {"channels": (2, 1), "ends": (2, 2), "glue": (8, 1)}
BUILDS = {name: ([a.replace("-units=3", f"-units={above}") for a in ends.MESSAGES],
                 [a.replace("-units=1", f"-units={below}").replace("=senders", f"={name}")
                  for a in ends.CHANNELS["senders"]]) for name, (above, below) in UNITS.items()}
PC32, PLT32, GOTPCREL = 2, 4, 9
TABLES = {0x277fd30: (0x5f5d34, 8)}
# GOT slot: function named by its relative relocation.
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e01e8: 0x5ce57c0, 0x64e01f8: 0x5bb59d0, 0x64e02e8: 0x5c9b050,
         0x64e4ca8: 0x5a8c0f0, 0x64e4cb8: 0x5a8e7c0, 0x64e4f98: 0x5a8d7c0, 0x64e4fa0: 0x5a8b3e0, 0x64e6ef8: 0x5a8d2f0,
         0x64e6f00: 0x5a8d900, 0x64e71d8: 0x5a8ddf0, 0x64e71e8: 0x5a8bdb0, 0x64e71f0: 0x5a8bb00, 0x64e7230: 0x5a8b510,
         0x64e72d0: 0x5a8d6d0, 0x64e72e0: 0x5a8cf40, 0x64e72e8: 0x5a8d490, 0x64e72f8: 0x5a8d5b0}
# Bytes of one value, by a function that frees or allocates its 32-value blocks.
PAYLOAD = {0x5a8bdb0: 176, 0x5a8d490: 48, 0x5a8d900: 64, 0x5a8cf40: 376, 0x5a8bb00: 32,
           0x2cdaf10: 40, 0x2cdb3b0: 8, 0x2cdb850: 32}
# Symbol name in the rebuilt object: the only #115 addresses it may stand for.
ROLES = {
    "drop_in_place$LT$messages..Split$GT$": [0x22fb580, 0x230e3c0, 0x5b0b620],
    "drop_in_place$LT$messages..Stakes$GT$": [0x2310be0, 0x5b24e80],
    "10dying_next": [0x2447f90, 0x2448aa0, 0x51dc470, 0x51dcbd0, 0x51dda90],
    "collections..btree": [0x246e3a0, 0x5242510],
    "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop": [0x24726c0, 0x2474870, 0x5246ec0, 0x5247710],
    "drop_in_place$LT$messages..Tc$GT$": [0x277faf0],
    "drop_in_place$LT$messages..Parent$GT$": [0x2780350],
    "drop_in_place$LT$messages..Status$GT$": [0x2780660],
    "drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64$C$messages..Stakes$RP$$GT$$GT$": [0x2a9dc20, 0x2c8afb0,
        0x2dde5f0, 0x4deb650, 0x57d95f0, 0x5a41900],
    "drop_in_place$LT$core..option..Option$LT$messages..L1Map$LT$$u5b$u8$u3b$$u20$32$u5d$$C$$LP$$RP$$GT$$GT$$GT$":
        [0x2a9eec0, 0x2c8be50, 0x2ddf590, 0x4debeb0, 0x57d9890, 0x5a42a50],
    "drop_in_place$LT$messages..View$GT$": [0x2abc340, 0x2ca02f0, 0x2dfe7a0, 0x4df9b80, 0x57e3b00, 0x5a51f90],
    "10find_block": [0x2ccf750, 0x2ccfe50, 0x2cd0010, 0x2cd01d0, 0x2cd0390],
    "chan..Rx$LT$T$C$S$GT$$u20$as": [0x2cd9a10, 0x2cd9bd0, 0x5aab0d0],
    "chan..Tx$LT$T$C$S$GT$$u20$as": [0x2cdaf10, 0x2cdb3b0, 0x2cdb850],
    "drop_in_place$LT$messages..Outbound$GT$": [0x57e22a0, 0x5a4bfb0],
    "Rx$LT$T$GT$3pop": [0x5818c00, 0x5818e00, 0x58191c0, 0x5819590, 0x5819960, 0x5819b20, 0x5819d10],
    "drop_in_place$LT$messages..L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$u64$GT$$GT$": [0x5a3fd80],
    "drop..Drop$GT$..drop..$u7b$$u7b$closure$u7d$$u7d$..Guard$LT$messages..Stored": [0x5a47480],
    "drop_in_place$LT$messages..Task$GT$": [0x5a4c620],
    "drop_in_place$LT$messages..Message$GT$": [0x5a4cfe0],
    "drop_in_place$LT$messages..Stored$GT$": [0x5a4e770],
    "drop_in_place$LT$messages..PeerView$GT$": [0x5a52040],
    "drop_in_place$LT$messages..Timeout$GT$": [0x5b27ef0],
    "Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop": [0x5b4db60],
    "_Unwind_Resume": [0x63f0a50],
    "_rjem_sdallocx": [0x64df4a0],
    "panic_in_cleanup": [0x64df4c0],
    "notify_waiters": [0x64e01e8],
    "lock_slow": [0x64e01f8],
    "process5abort": [0x64e02e8],
    "Arc$LT$T$C$A$GT$9drop_slow": [0x64e4ca8, 0x64e4cb8, 0x64e4f98, 0x64e4fa0, 0x64e6ef8, 0x64e6f00, 0x64e71d8,
        0x64e71e8, 0x64e71f0, 0x64e7230, 0x64e72d0, 0x64e72e0, 0x64e72e8, 0x64e72f8],
}
# (role, build, symbol pattern, size): {#115 address: destination of each relocation in offset order}
FUNCTIONS = {
    ("drop Option<L1Map<Digest, ()>>", "channels",
     r"drop_in_place\$LT\$core\.\.option\.\.Option\$LT\$messages\.\.L1Map\$LT\$\$u5b\$u8\$u3b\$\$u20\$32\$u5d\$\$C\$\$LP\$\$RP\$\$GT\$\$GT\$\$GT\$17h", 57): {
        0x2a9eec0: [0x64df4a0, 0x2474870],
        0x2c8be50: [0x64df4a0, 0x2474870],
        0x2ddf590: [0x64df4a0, 0x2474870],
        0x4debeb0: [0x64df4a0, 0x5246ec0],
        0x57d9890: [0x64df4a0, 0x5246ec0],
        0x5a42a50: [0x64df4a0, 0x5246ec0],
    },
    ("drop the receiver guard of Stored", "channels",
     r"\.\.Guard\$LT\$messages\.\.Stored", 119): {
        0x5a47480: [0x5819590, 0x5a4e770, 0x5819590, 0x64e02e8],
    },
    ("drop the receiver guard of Task", "channels",
     r"\.\.Guard\$LT\$messages\.\.Task", 130): {
        0x5a47090: [0x5818e00, 0x5818e00, 0x5a4c620, 0x64e02e8],
    },
    ("drop the receiver guard of PeerView", "channels",
     r"\.\.Guard\$LT\$messages\.\.PeerView", 130): {
        0x5a47e90: [0x5818c00, 0x5818c00, 0x5a52040, 0x64e02e8],
    },
    ("drop Counted<UnboundedSender<Words>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Words\$GT\$", 137): {
        0x2a96ba0: [0x2cdaf10, 0x64e7230, 0x64e4ca8, 0x64e7230, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2c84b50: [0x2cdaf10, 0x64e7230, 0x64e4ca8, 0x64e7230, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<u64>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$u64\$GT\$", 137): {
        0x2ab96c0: [0x2cdb3b0, 0x64e72d0, 0x64e4ca8, 0x64e72d0, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2c9d1f0: [0x2cdb3b0, 0x64e72d0, 0x64e4ca8, 0x64e72d0, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Words, second copy>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Words\$GT\$", 137): {
        0x2ac62f0: [0x2cdaf10, 0x64e72f8, 0x64e4ca8, 0x64e72f8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2ca8d30: [0x2cdaf10, 0x64e72f8, 0x64e4ca8, 0x64e72f8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedReceiver<Frame>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$messages\.\.Frame\$GT\$", 137): {
        0x2dd7a90: [0x2cd9a10, 0x64e71d8, 0x64e4ca8, 0x64e71d8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedReceiver<Numbered<Frame>>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$messages\.\.Numbered\$LT\$messages\.\.Frame\$GT\$\$GT\$", 137): {
        0x2dddbb0: [0x2cd9bd0, 0x64e71f0, 0x64e4ca8, 0x64e71f0, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Numbered<Frame>>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Numbered\$LT\$messages\.\.Frame\$GT\$\$GT\$", 137): {
        0x2dddc40: [0x2cdb850, 0x64e71f0, 0x64e4ca8, 0x64e71f0, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedReceiver<Stored>>", "ends",
     r"Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$messages\.\.Stored\$GT\$", 137): {
        0x4f354e0: [0x5aab0d0, 0x64e72e8, 0x64e4ca8, 0x64e72e8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Frame", "channels",
     r"drop_in_place\$LT\$messages\.\.Frame\$GT\$17h", 138): {
        0x2c9f600: [0x64e4f98, 0x64e4fa0, 0x64e4cb8, 0x64e4fa0, 0x63f0a50, 0x64df4c0],
        0x57e37e0: [0x64e4f98, 0x64e4fa0, 0x64e4cb8, 0x64e4fa0, 0x63f0a50, 0x64df4c0],
    },
    ("drop the receiver guard of Message", "channels",
     r"\.\.Guard\$LT\$messages\.\.Message", 148): {
        0x5a472b0: [0x5819d10, 0x5819d10, 0x5a4cfe0, 0x64e02e8],
    },
    ("drop View", "channels",
     r"drop_in_place\$LT\$messages\.\.View\$GT\$17h", 168): {
        0x2abc340: [0x24726c0, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
        0x2ca02f0: [0x24726c0, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
        0x2dfe7a0: [0x24726c0, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
        0x4df9b80: [0x5247710, 0x51dc470, 0x5242510, 0x63f0a50, 0x64df4c0],
        0x57e3b00: [0x5247710, 0x51dc470, 0x5242510, 0x63f0a50, 0x64df4c0],
        0x5a51f90: [0x5247710, 0x51dc470, 0x5242510, 0x63f0a50, 0x64df4c0],
    },
    ("<Vec<Split> as Drop>::drop", "glue",
     r"Vec\$LT\$T\$C\$A\$GT\$.*Drop\$GT\$4drop", 180): {
        0x2325ab0: [0x64e4f98, 0x64e4fa0, 0x64e4fa0, 0x64df4c0, 0x22fb580, 0x63f0a50, 0x64df4c0],
        0x2328280: [0x64e4f98, 0x64e4fa0, 0x64e4fa0, 0x64df4c0, 0x230e3c0, 0x63f0a50, 0x64df4c0],
        0x5b4c550: [0x64e4f98, 0x64e4fa0, 0x64e4fa0, 0x64df4c0, 0x5b0b620, 0x63f0a50, 0x64df4c0],
    },
    ("drain a closing channel of Bytes", "channels",
     r"Guard\$LT\$T\$C\$S\$GT\$5drain", 184): {
        0x5aaba30: [0x5819960, 0x64e4cb8, 0x5819960, 0x64e4cb8, 0x64e02e8],
    },
    ("drop Task", "channels",
     r"drop_in_place\$LT\$messages\.\.Task\$GT\$17h", 188): {
        0x57e1ec0: [0x5b4db60, 0x64e4cb8, 0x57e22a0, 0x64df4a0, 0x64df4a0, 0x63f0a50],
        0x5a4c620: [0x5b4db60, 0x64e4cb8, 0x5a4bfb0, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    },
    ("drain a closing channel of Numbered<Bytes>", "channels",
     r"Guard\$LT\$T\$C\$S\$GT\$5drain", 192): {
        0x5aab740: [0x5819b20, 0x64e4cb8, 0x5819b20, 0x64e4cb8, 0x64e02e8],
    },
    ("drop UnboundedSender<Task>", "channels",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Task\$GT\$\$GT\$17h", 213): {
        0x2c823b0: [0x2cd0010, 0x64e6f00, 0x64e6f00, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<Message>", "channels",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Message\$GT\$\$GT\$17h", 213): {
        0x2c82750: [0x2ccf750, 0x64e72e0, 0x64e72e0, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<Frame>", "channels",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Frame\$GT\$\$GT\$17h", 213): {
        0x2c87830: [0x2ccfe50, 0x64e71d8, 0x64e71d8, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<PeerView>", "channels",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.PeerView\$GT\$\$GT\$17h", 213): {
        0x2c87bf0: [0x2cd0390, 0x64e71e8, 0x64e71e8, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<String>", "channels",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$alloc\.\.string\.\.String\$GT\$\$GT\$17h", 213): {
        0x2cac3f0: [0x2cd01d0, 0x64e6ef8, 0x64e6ef8, 0x63f0a50, 0x64df4c0],
    },
    ("Arc<Chan<PeerView>>::drop_slow", "channels",
     r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 268): {
        0x5a8bdb0: [0x5818c00, 0x5a52040, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Frame>>", "channels",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Frame\$GT\$\$GT\$\$GT\$17h", 270): {
        0x2a93300: [0x2ccfe50, 0x64e71d8, 0x64e4ca8, 0x64e71d8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2c82250: [0x2ccfe50, 0x64e71d8, 0x64e4ca8, 0x64e71d8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2dd7b20: [0x2ccfe50, 0x64e71d8, 0x64e4ca8, 0x64e71d8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("Arc<Chan<Stored>>::drop_slow", "channels",
     r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 274): {
        0x5a8d490: [0x5819590, 0x5a4e770, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    },
    ("Arc<Chan<Task>>::drop_slow", "channels",
     r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 278): {
        0x5a8d900: [0x5818e00, 0x5a4c620, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    },
    ("Arc<Chan<Message>>::drop_slow", "channels",
     r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 284): {
        0x5a8cf40: [0x5819d10, 0x5a4cfe0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    },
    ("<Vec<Timeout> as Drop>::drop", "channels",
     r"Vec\$LT\$T\$C\$A\$GT\$.*Drop\$GT\$4drop", 311): {
        0x5b4e8d0: [0x64df4a0, 0x51dda90, 0x5b27ef0, 0x63f0a50, 0x64df4c0],
    },
    ("<Rx<Stored> as Drop>::drop", "channels",
     r"chan\.\.Rx\$LT\$T\$C\$S\$GT\$.*Drop\$GT\$4drop17h", 406): {
        0x5aab0d0: [0x64e01e8, 0x5819590, 0x5a4e770, 0x5819590, 0x5a4e770, 0x5819590, 0x64e02e8, 0x64e01f8,
            0x5a47480, 0x63f0a50, 0x64df4c0],
    },
    ("drop Message", "glue",
     r"drop_in_place\$LT\$messages\.\.Message\$GT\$17h", 451): {
        0x277fd30: [0x5f5d34, 0x64df4a0, 0x2780350, 0x64e4cb8, 0x64e4f98, 0x64e4fa0, 0x277faf0, 0x2780660,
            0x64df4a0, 0x2448aa0, 0x64e4fa0, 0x63f0a50, 0x64df4c0],
    },
    ("Arc<Chan<Numbered<Frame>>>::drop_slow", "channels",
     r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow", 501): {
        0x5a8bb00: [0x64e4f98, 0x64e4fa0, 0x58191c0, 0x64e4cb8, 0x64e4f98, 0x64e4fa0, 0x64e4cb8, 0x64df4a0,
            0x64df4a0, 0x64e4fa0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Status", "glue",
     r"drop_in_place\$LT\$messages\.\.Status\$GT\$17h", 681): {
        0x5a5bad0: [0x64df4a0, 0x51dcbd0, 0x51dc470, 0x51dc470, 0x64df4a0, 0x51dcbd0, 0x5242510, 0x64df4c0,
            0x5242510, 0x5a3fd80, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop PeerView", "channels",
     r"drop_in_place\$LT\$messages\.\.PeerView\$GT\$17h", 945): {
        0x2abc3f0: [0x2447f90, 0x64df4a0, 0x2310be0, 0x64df4a0, 0x2447f90, 0x64df4a0, 0x2474870, 0x24726c0,
            0x2447f90, 0x246e3a0, 0x64df4c0, 0x2310be0, 0x64df4a0, 0x64df4c0, 0x246e3a0, 0x64df4a0, 0x2a9dc20,
            0x246e3a0, 0x2a9eec0, 0x2abc340, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2ca03a0: [0x2447f90, 0x64df4a0, 0x2310be0, 0x64df4a0, 0x2447f90, 0x64df4a0, 0x2474870, 0x24726c0,
            0x2447f90, 0x246e3a0, 0x64df4c0, 0x2310be0, 0x64df4a0, 0x64df4c0, 0x246e3a0, 0x64df4a0, 0x2c8afb0,
            0x246e3a0, 0x2c8be50, 0x2ca02f0, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x2dfe850: [0x2447f90, 0x64df4a0, 0x2310be0, 0x64df4a0, 0x2447f90, 0x64df4a0, 0x2474870, 0x24726c0,
            0x2447f90, 0x246e3a0, 0x64df4c0, 0x2310be0, 0x64df4a0, 0x64df4c0, 0x246e3a0, 0x64df4a0, 0x2dde5f0,
            0x246e3a0, 0x2ddf590, 0x2dfe7a0, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x4df9c30: [0x51dc470, 0x64df4a0, 0x5b24e80, 0x64df4a0, 0x51dc470, 0x64df4a0, 0x5246ec0, 0x5247710,
            0x51dc470, 0x5242510, 0x64df4c0, 0x5b24e80, 0x64df4a0, 0x64df4c0, 0x5242510, 0x64df4a0, 0x4deb650,
            0x5242510, 0x4debeb0, 0x4df9b80, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x57e3bb0: [0x51dc470, 0x64df4a0, 0x5b24e80, 0x64df4a0, 0x51dc470, 0x64df4a0, 0x5246ec0, 0x5247710,
            0x51dc470, 0x5242510, 0x64df4c0, 0x5b24e80, 0x64df4a0, 0x64df4c0, 0x5242510, 0x64df4a0, 0x57d95f0,
            0x5242510, 0x57d9890, 0x57e3b00, 0x63f0a50, 0x64df4c0, 0x64df4c0],
        0x5a52040: [0x51dc470, 0x64df4a0, 0x5b24e80, 0x64df4a0, 0x51dc470, 0x64df4a0, 0x5246ec0, 0x5247710,
            0x51dc470, 0x5242510, 0x64df4c0, 0x5b24e80, 0x64df4a0, 0x64df4c0, 0x5242510, 0x64df4a0, 0x5a41900,
            0x5242510, 0x5a42a50, 0x5a51f90, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
}
# One call path from each function up to a function of the consensus closure packet.
PATHS = {
    0x2325ab0: [0x2cc1120, 0x2cbbbe0], 0x2328280: [0x2e157c0], 0x277fd30: [0x282ad70, 0x2af77f0],
    0x2a93300: [0x2a93f30, 0x2af0660], 0x2a96ba0: [0x2af0660], 0x2a9eec0: [0x2abc3f0, 0x2af7150],
    0x2ab96c0: [0x2af0660], 0x2abc340: [0x2af0660], 0x2abc3f0: [0x2af7150], 0x2ac62f0: [0x2af0660],
    0x2c82250: [0x2c82ab0, 0x2cbbbe0], 0x2c823b0: [0x2cee870, 0x2af0660], 0x2c82750: [0x2ceec90, 0x2af0660],
    0x2c84b50: [0x2cbbbe0], 0x2c87830: [0x2cef6e0, 0x2af45f0, 0x2af0660], 0x2c87bf0: [0x2cee660, 0x2af0660],
    0x2c8be50: [0x2ca03a0, 0x2cbfd10, 0x2af0660], 0x2c9d1f0: [0x2cbbbe0],
    0x2c9f600: [0x2cd9a10, 0x2a93270, 0x2af0660], 0x2ca02f0: [0x2cbbbe0], 0x2ca03a0: [0x2cbfd10, 0x2af0660],
    0x2ca8d30: [0x2cbbbe0], 0x2cac3f0: [0x2cee240, 0x2af0660], 0x2dd7a90: [0x2e06e40, 0x2af0660],
    0x2dd7b20: [0x2e06e40, 0x2af0660], 0x2dddbb0: [0x2e06e40, 0x2af0660], 0x2dddc40: [0x2e06e40, 0x2af0660],
    0x2ddf590: [0x2dfe850, 0x2e098e0], 0x2dfe7a0: [0x2e1b6b0], 0x2dfe850: [0x2e098e0], 0x4debeb0: [0x4dfe6d0],
    0x4df9b80: [0x4df9c30, 0x4dfe6d0], 0x4df9c30: [0x4dfe6d0], 0x4f354e0: [0x4faf9c0],
    0x57d9890: [0x57e3bb0, 0x581aeb0, 0x4dfe6d0], 0x57e1ec0: [0x581b6b0, 0x5a79730],
    0x57e37e0: [0x581b2b0, 0x5a7b2c0], 0x57e3b00: [0x57e3bb0, 0x581aeb0, 0x4dfe6d0],
    0x57e3bb0: [0x581aeb0, 0x4dfe6d0], 0x5a42a50: [0x5a52040, 0x4dfe6d0],
    0x5a47090: [0x5a3b0b0, 0x5a79040, 0x2af0660], 0x5a472b0: [0x5a572a0, 0x5a7b2c0],
    0x5a47480: [0x5aab0d0, 0x4f354e0, 0x4faf9c0],
    0x5a47e90: [0x5a3a8d0, 0x5a5c580, 0x5a81ed0, 0x2af45f0, 0x2af0660], 0x5a4c620: [0x5a79730],
    0x5a51f90: [0x5a52040, 0x4dfe6d0], 0x5a52040: [0x4dfe6d0], 0x5a5bad0: [0x5a4bfb0, 0x5a7c4d0],
    0x5a8bb00: [0x2a93f30, 0x2af0660], 0x5a8bdb0: [0x2a93d90, 0x2af0660], 0x5a8cf40: [0x2ac2350, 0x2af0660],
    0x5a8d490: [0x2ac3360, 0x2af0660], 0x5a8d900: [0x29f2a90, 0x29f7280], 0x5aab0d0: [0x4f354e0, 0x4faf9c0],
    0x5aab740: [0x5a406d0, 0x5a7c7d0, 0x2af0660], 0x5aaba30: [0x5a5cf00, 0x5a7dce0],
    0x5b4c550: [0x5a4c1e0, 0x5a81ed0, 0x2af45f0, 0x2af0660], 0x5b4e8d0: [0x5960010, 0x2e112f0],
}


def edges(target):
    """Each destination has one role, and each GOT slot leads to the function named here."""
    role = {dest: name for name, dests in ROLES.items() for dest in dests}
    check(len(role) == sum(map(len, ROLES.values())), "one role per destination")
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest and dest in target.ends, f"slot {slot:#x}")
    used = {dest for rows in FUNCTIONS.values() for dests in rows.values() for dest in dests}
    check(used == set(role) | {table for table, _ in TABLES.values()}, "roles in use")
    out = {}
    for rows in FUNCTIONS.values():
        for start, dests in rows.items():
            out[start] = [(".rodata._ZN4core3ptr38drop_in_place$LT$messages..Message$GT$", PC32, dest)
                          if dest not in role else (role[dest], GOTPCREL if dest in SLOTS else PLT32, dest)
                          for dest in dests]
    return out


def blocks(target):
    """A channel block holds 32 values and 32 bytes of links. Its size is passed to the allocator."""
    for start, size in PAYLOAD.items():
        check(any(op+struct.pack("<I", 32*size+32) in target.body(start) for op in (b"\xbe", b"\xbf")),
              ("block size", hex(start)))
    return {hex(start): 32*size+32 for start, size in sorted(PAYLOAD.items())}


def rebuild(target):
    ends.HERE, objects = HERE, {}
    for name, (above, below) in BUILDS.items():
        ends.MESSAGES, ends.CHANNELS = above, {name: below}
        objects[name] = [Object(data) for data in ends.build()[name]]
    records, code, seen, sites = [], b"", {}, edges(target)
    for (role, name, pattern, size), rows in FUNCTIONS.items():
        for start in rows:
            record, body = ends.analyze(target, objects[name], role, pattern, start, size, sites[start])
            # Functions with the same body share one excerpt.
            record["source_offset"] = seen.setdefault(body, len(code))
            if record["source_offset"] == len(code):
                code += body
            records.append(record | {"build": name})
    drops.TABLES = TABLES
    return records, code, drops.tables(target, [o for objs in objects.values() for o in objs], records)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    sizes = blocks(target)
    drops.PATHS = PATHS
    records, code, jumps = rebuild(target)
    check((records, code, jumps) == rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendor=ends.VENDOR, manifest=ends.MANIFEST, builds=BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got={hex(s): hex(d) for s, d in sorted(SLOTS.items())}, block_bytes=sizes, jump_tables=jumps,
                  call_paths=drops.paths(target, [r["start"] for r in records]), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["comparison"]["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus channels, {len(records)} FDEs, {total} bytes, {total} corruption controls, two builds")


if __name__ == "__main__":
    main()
