"""Prints observations.txt: what #115 did with the queues of the written chains, the check of chains.txt and the controls.
`--write` replaces chains.txt. About four minutes on one core."""
import collections
import sys
from pathlib import Path

import scenes as S  # first: system.py puts another packet with a gen.py on the path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen import text  # noqa: E402
from x86_115 import SHA256, Halt, load_image  # noqa: E402

DRAWN = 100
image = load_image()
print("target", SHA256)

written, lines, made, kinds = {c[0]: c for c in S.written()}, {}, [], collections.Counter()
for c in [*written.values(), *S.drawn(DRAWN)]:
    lines[c[0]] = text(*c, image)[0]
    made += lines[c[0]]
    kinds["chains"] += 1
    for x in lines[c[0]]:
        f = x.split()
        if f[0] == "system":
            kinds["system transactions " + {"-": "refused", "0": "failed", "1": "succeeded"}[f[7]]] += 1
        elif f[0] in ("block", "ran", "refused"):
            kinds[f[0]] += 1
path = Path(__file__).resolve().parent / "chains.txt"
made = "\n".join(made) + "\n"
if "--write" in sys.argv:
    path.write_text(made)
print("\nchains.txt %s: %s" % ("equal" if path.read_text() == made else "DIFFERS",
                               ", ".join("%d %s" % (v, k) for k, v in sorted(kinds.items()))))

NAMES = {S.HYPE.hex(): "HYPE", S.USDC.hex(): "system-0", S.OTHER.hex(): "system-5", S.U.hex(): "user", S.W.hex(): "wallet",
         S.T.hex(): "token", S.S.hex(): "reserve", "a9059cbb": "transfer", "6ddde35e": "coreReceiveWithData", "": "-"}
named = lambda x: NAMES.get(x, x[:8] + ("" if len(x) <= 8 else ".."))  # noqa: E731
print("\nwritten chains, per block: sender > receiver, nonce, gas limit, value, call; success and cumulative gas, or refused")
for name in written:
    print("  " + name)
    for x in lines[name]:
        f = x.split()
        if f[0] == "block":
            print("    block %s, %s" % (f[3], "big" if f[1] == "1" else "small"))
        elif f[0] == "system":
            call = named("" if f[6] == "-" else f[6][:8])
            if call == "transfer":
                call += " %s %d" % (named(f[6][32:72]), int(f[6][72:136], 16))
            print("      %s > %s %s %s %d %s; %s" % (named(f[1]), named(f[2]), f[3], f[4], int(f[5], 16), call,
                                                    "refused" if f[7] == "-" else " ".join(f[7:])))
        elif f[0] == "failed":
            print("      failed list: %d of token %s to %s%s" % (int(f[1], 16), f[2], named(f[3]), ", with data" if f[4] == "1" else ""))

print("\ncontrols: one byte of the target changed, the named chain must change")
for va, old, new, name, what in (
        (0x4353B94, 0x5A, 0x5B, "reserve-topup", "90 parts for the reserve"),
        (0x4353BEC, 0x64, 0x65, "reserve-all-in-wallet", "of 100"),
        (0x4353E82, 0x40, 0x41, "reserve-topup", "gas limit of the reserve transfer"),
        (0x434C870, 0x40, 0x41, "reserve-topup", "gas limit of the top-up"),
        (0x434CBCA, 0x00, 0x01, "failed", "least amount of the failed list"),
        (0x434CB58, 0x20, 0x21, "failed", "system address of the failed list"),
        (0x4345A68, 0x70, 0x71, "reserve-topup", "selector of balanceOf")):
    assert image.blob[image.offset(va)] == old, (hex(va), hex(image.blob[image.offset(va)]))
    try:
        state = "NOT DETECTED" if text(*written[name], image, patches={va: new})[0] == lines[name] else "detected"
    except Halt as e:
        state = "detected (%s)" % str(e)[:60]
    print("  %#x %s, %s: %s" % (va, what, name, state))
