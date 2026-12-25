"""Recheck the literal and caller disagreements of all 14 data-conflict FDEs."""
import collections

from audit import require, digest, scope

SV = (0x2415210, 0x4220170, 0x54A9A40)
USERS = (0x2921010, 0x44D4580)
ADDITIONAL = (*SV, 0x2EDFCF0, *USERS, 0x59D83A0)
TAGS = {
    **{s: ("abci", "Locus.ust row field s, optional two-label JSON payload s/v") for s in SV},
    0x2EDFCF0: ("orderbook", "bid/ask side JSON for TwapState and FrontendOpenOrder"),
    0x2921010: ("l1-shared", "UserNonce pretty JSON shared by bridge and vote trackers"),
    0x44D4580: ("l1-shared", "UserNonce borrowed named MessagePack shared by bridge and vote trackers"),
    0x59D83A0: ("action-wire", "borrowed Envelope expiresAfter, optional u64 field"),
}


def audit(im):
    # The strings name the incoming data flow, not necessarily a source type.
    chains = {
        0x2415210: [[0x2A8B400, 0x2B6EC80, 0x255D390, 0x2413F00, 0x2457470, 0x2590DA0]],
        0x4220170: [[0x3C2E340, 0x3D2C830, 0x464EC20, 0x421ED60, 0x43080D0, 0x4656BA0]],
        0x54A9A40: [[s, 0x5670AD0, 0x5017C20, 0x54A94C0, 0x5671920, 0x50A0420]
                    for s in (0x55E9430, 0x55E98C0)],
        0x2EDFCF0: [[s, 0x2EBE5C0] for s in (0x2ED8740, 0x2F143B0, 0x2F15790)],
        0x2921010: [[0x293AF20, 0x259EE10, 0x2554F90], [0x28A7340, 0x259C650, 0x255C580],
                    [0x28A98B0, 0x25B3AF0, 0x2560D30]],
        0x44D4580: [[0x44F7D10, 0x413B390, 0x41D30C0], [0x3683BD0, 0x41625C0, 0x41D30C0],
                    [0x3683980, 0x4186FD0, 0x41D30C0]],
        0x59D83A0: [[0x52A3940, 0x59230D0]],
        0x2940140: [[0x2893510]],
        0x2914290: [[0x2BD0EF0]], 0x46D3550: [[0x36AEF70]],
        0x14651B0: [[0x1465260]], 0x5C3EDF0: [[0x5C3F000]],
        0x25EACF0: [[0x23209B0]], 0x51AD190: [[0x51002F0]],
    }
    targets = scope()
    traces, fdes = {}, {}

    def refs(s):
        _, fields, complete = im.refs(s)
        require(complete, f"incomplete {s:#x}")
        fdes[hex(s)] = [hex(im.frames[s]), digest(im.read(s, im.frames[s]-s))]
        return fields

    def literals(s, names):
        found = {}
        for key in names:
            data = key.encode()
            sources = [(off, hex(x)) for off, k, x, _ in refs(s)
                       if k == "d" and im.read(x, len(data)) == data]
            require(sources, f"literal {s:x} {key}")
            found[key] = sources
        return found

    for s, paths in chains.items():
        rows = []
        for n, path in enumerate(paths):
            evidence = {}
            if s in SV:
                keys = {0: ["ctx", "cls", "scl", "ftr"], 1: ["ust"],
                        3: ["ln", "R", "C", "P", "t", "no", "f", "r", "a"], 4: ["s"]}
            elif s in USERS:
                keys = {0: ["finished_withdrawal_to_time"] if n == 0 else ["name", "hsc", "i"]}
            elif s == 0x2EDFCF0:
                keys = {0: ["coin", "side"]}
            elif s in (0x2914290, 0x46D3550):
                keys = {0: ["Action", "CreateSubAccount", "type", "createSubAccount"]}
            elif s == 0x59D83A0:
                keys = {1: ["signature", "vaultAddress", "action", "isFrontend", "nonce"]}
            elif s == 0x2940140:
                keys = {0: ["a", "b", "p", "s", "r"]}
            else:
                keys = {}
            for j, names in keys.items():
                evidence[hex(path[j])] = literals(path[j], names)
            links = []
            for a, b in zip(path, path[1:] + [s], strict=True):
                hits = [(o, k) for o, k, x, _ in refs(a) if x == b]
                require(hits, f"edge {a:x} to {b:x}")
                links.append([hex(a), hits, hex(b)])
            rows.append(dict(edges=links, literals=evidence))
        old = int(targets[s]["twin"], 16)
        original = {o: x for o, k, x, _ in refs(old) if k == "d"}
        disagreements = []
        for off, k, x, _ in refs(s):
            if k != "d" or x == original[off]:
                continue
            # Explicit lengths from the old and new models, not C-string scans.
            size = {0x14651B0: 56, 0x5C3EDF0: 48, 0x25EACF0: 40, 0x51AD190: 40,
                    0x2914290: 22 if off == 11 else 4, 0x46D3550: 22 if off == 20 else 4,
                    0x59D83A0: 12}.get(s, 1)
            before, after = im.read(original[off], size), im.read(x, size)
            if before != after:
                disagreements.append([off, hex(original[off]), before.hex(), hex(x), after.hex()])
        require(disagreements, f"no changed data {s:x}")
        traces[hex(s)] = dict(paths=rows, twin=hex(old), data_differences=disagreements)
    require(len(traces) == 14, "all data conflicts")
    return dict(fdes=fdes, traces=traces)
