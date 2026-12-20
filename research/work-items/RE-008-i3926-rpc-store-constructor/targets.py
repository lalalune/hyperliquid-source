"""Link plan in compiler relocation order, using only observed #115 destinations."""
import runpy

from build import ORIGINAL, WORK

PRIOR = runpy.run_path(str(ORIGINAL / "census.py"))
CLEANUP = runpy.run_path(str(WORK / "RE-008-node115-rpc-store-cleanup/census.py"))
SHA = PRIOR["SHA"]
CTOR, WORKER, PAIR = PRIOR["START"], PRIOR["WORKER"], PRIOR["STORES"]
RX, TX = 0x4F354E0, 0x4F35570
TAIL, DAILY = CLEANUP["TAIL"], 0x4F34F60
WAKES, COUNT = 0x64E72E8, 0x64E4CA8
RESUME, PANIC, FREE = PRIOR["RESUME"], PRIOR["PANIC"], CLEANUP["FREE"]
CLOSE, REG = 0x64DFE78, 0x64E10A0
ERROR, BUFFER, OPTIONAL, NAME = 0x14C4D00, 0x582C410, 0x4F2D5F0, 0x4F34480
OBS, TABLE, CALLBACK = 0x4E511C0, 0x4ECFCE0, 0x4F31290
END_DROP = [WAKES, COUNT, WAKES, COUNT, RESUME, PANIC, PANIC]
RPC = {
    CTOR: PRIOR["EDGES"],
    WORKER: PRIOR["HELPERS"][WORKER],
    PAIR: PRIOR["HELPERS"][PAIR],
    RX: [0x5AAB0D0, *END_DROP],
    TX: [0x581BC40, *END_DROP],
    **{va: list(fields.values()) for va, fields in CLEANUP["SITES"].items()},
    0x51BD0E0: [0x51E06D0, CLEANUP["ARC"], 0x51E06D0],
    0x51BF770: [0x51E6650, FREE, 0x51C4200, 0x51E6650],
    0x57DD490: [CLEANUP["ARC"], RESUME, PANIC],
    0x57D9340: [FREE, 0x57E26F0],
    0x57D9B70: [FREE, 0x57E26F0, 0x57D9340, RESUME, PANIC],
}
PROFILE = {
    TAIL: [FREE, FREE, FREE, DAILY, DAILY, OBS, FREE, FREE, FREE, RESUME,
           DAILY, TABLE, PANIC, CALLBACK, RESUME, PANIC],
    DAILY: [0x14C3950, 0x1533E80, ERROR, BUFFER, FREE, CLOSE, FREE, FREE, REG,
            FREE, FREE, CLOSE, FREE, RESUME, OPTIONAL, FREE, FREE, NAME, RESUME, PANIC, PANIC],
    TABLE: [OBS, FREE],
    CALLBACK: [FREE, FREE, RESUME],
    ERROR: [FREE, FREE, FREE, FREE, RESUME],
    OPTIONAL: [BUFFER, FREE, CLOSE, FREE, CLOSE, RESUME],
    NAME: [REG, FREE, FREE, RESUME],
}
NEW = (CTOR, TAIL, DAILY)
STRINGS = {0x91998A: b"rpc update", 0x919994: b"consensus rpc store"}
LOCATIONS = {
    0x649FA38: (b"node/src/consensus/rpc.rs", 101, 37),
    0x649FA50: (b"node/src/consensus/rpc.rs", 102, 50),
    0x6401480: (b"base/src/lu.rs", 215, 36),
}
INIT, VT, ONCE = PRIOR["INIT"], PRIOR["VT"], 0x6401200
DATA = {*STRINGS, *LOCATIONS, INIT, VT, ONCE}
SLOTS = {**CLEANUP["SLOTS"], **PRIOR["SLOTS"], WAKES: 0x5A8D490,
         COUNT: 0x5A8C0F0, REG: 0x1570BF0}
IMPORTS = {PRIOR["COPY"]: "memcpy", CLOSE: "close"}
ROLES = {
    **CLEANUP["ROLES"], TAIL: "up..Tail", CTOR: "construct",
    WORKER: "rpc..construct", PAIR: "rpc..Stores", RX: "rpc..Receiver", TX: "rpc..Sender",
    0x4F30D40: "up..Shared$LT$alloc..sync..Arc", 0x4F31640: "up..Shared$LT$up..Header",
    0x5AB20D0: "rpc2tx", 0x5AB1CE0: "rpc5block", 0x5AB72C0: "rpc7channel",
    0x15D6730: "shared6launch", 0x15DACD0: "pin..Pin", 0x64DF480: "_rjem_malloc",
    0x64DF490: "handle_alloc_error", 0x64DF9F0: "Once4call", 0x5AAB0D0: "chan..Rx",
    0x581BC40: "5close", 0x57E26F0: "up..Parent", 0x57D9340: "up..Header",
    0x57D9B70: "up..Header", 0x51C4200: "up..Parent", INIT: "INITIALIZE_TASK_OBSERVERS_ONCE",
    OBS: "inspect..Observer", DAILY: "inspect..DailyLiner", TABLE: "RawTable",
    CALLBACK: "boxed..Box", ERROR: "io..error..Error", BUFFER: "BufWriter",
    OPTIONAL: "option..Option", NAME: "registration..Registration", REG: "Registration",
    0x14C3950: "Liner6writer", 0x1533E80: "flush_buf",
    **{k: "9drop_slow" for k in (PRIOR["TX"], PRIOR["BLOCK"], PRIOR["OWNER"], WAKES, COUNT)},
    **IMPORTS,
}
