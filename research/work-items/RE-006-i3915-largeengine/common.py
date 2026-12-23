"""Analysis context shared by the #115 large orderbook engine checks."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCRATCH = ROOT / "work/largeengine"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("do not disable the interpreter's checks")
sys.path[:0] = [str(HERE.parent / p) for p in (
    "RE-006-node115-whole-match-call",
    "RE-006-node115-engine-copy",
    "RE-010-node115-spot-whole-call",
)]
import verify as v
import copy_replay as cr
import spot_replay as s
from replay import x, require, World, LIMIT


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def image():
    return x.load_image(expected=SHA)


def save(name, record):
    body = (json.dumps(record, indent=1, sort_keys=True) + "\n").encode()
    path = HERE / name
    if "--write" in sys.argv:
        path.write_bytes(body)
    else:
        require(body == path.read_bytes(), name + " drift")
    print(name, digest(body))


class LargePerp(World):
    ENTRY = 0x23ea310
    CANCEL_ENTRY = 0x23cdb30


class LargeSpot(s.Spot):
    ENTRY = 0x23e88a0


# Three orderbook specializations in the same order throughout the packet.
PERP = (0x23ebea0, 0x5901dd0, 0x5909b30)
SPOT = (0x23f0a80, 0x5905cf0, 0x590da50)
ADD = (0x23fcb20, 0x5919660, 0x5919540)
REMOVE_P = (0x23f6680, 0x59138d0, 0x5913680)
REMOVE_S = (0x23f6a30, 0x5913430, 0x5913b20)
P_LINK = (0x23cd2d0, 0x58df360, 0x58df360)
S_LINK = (0x23cd700, 0x58df790, 0x58df790)
PHASES = {
    "add": ADD,
    "perp-remove": REMOVE_P, "spot-remove": REMOVE_S,
    "perp": PERP, "spot": SPOT,
    "perp-link": P_LINK, "spot-link": S_LINK,
    "maker": (0x23f5460, 0x5911dd0, 0x5912740),
    "priority-range": (0x2dbd590, 0x4dce580, 0x4dce580),
    "priority-next": (0x262dc90, 0x4e188f0, 0x4e188f0),
    "priority-insert": (0x2daee20, 0x4dbe910, 0x4dbe910),
    "spot-leg": (0x22efa60, 0x50bd800, 0x50be510),
    "perp-effects": (0x22f6d50, 0x50ebc20, 0x50ebc20),
    "perp-reduce-size": (0x25da3e0, 0x5192060, 0x5192060),
    "spot-reduce-size": (0x25da200, 0x5192240, 0x5192240),
    "perp-queue": (0x2346ea0, 0x5b7f350, 0x5b8a3a0),
    "spot-queue": (0x237b930, 0x5b96cd0, 0x5b70590),
}

# An extra indirect through a register in the large spot engine corresponds to
# a GOT-indirect memcpy in each smaller engine. The other seven are via registers.
FILL_COPIES = (
    (0x23f1de0, 0x23f1df3, 0x23f1e01, 0x23f1e66, 0x23f1e88, 0x23f1f36, 0x23f1ff4, 0x23f20a4),
    (0x590710a, 0x590711d, 0x590712e, 0x5907194, 0x59071b5, 0x590725c, 0x59072fb, 0x59073b4),
    (0x590ee6a, 0x590ee7d, 0x590ee8e, 0x590eef4, 0x590ef15, 0x590efbc, 0x590f05b, 0x590f114),
)
COPY_LENGTHS = (0x128, 0x128, 0x250, 0x246, 0x246, 0x2b8, 0x288, 0x288)
