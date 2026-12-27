"""Static, stdlib-only replay of the #115 AlertConfig ownership evidence."""
import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import iter_unpack, unpack_from

ID = "RE-001-node115-transport-alert-dec27"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAME = b"struct AlertConfig"
DESC = NAME + b" with 1 element"
KEY = b"bucket_limit_mult_threshold"
RATE = b"net_utils/src/rate_limiter.rs"
LABEL = b"ip_rate_limiter_alert_config"
INVALID_LENGTH, INIT, RELOAD = 0x47613c0, 0x47735e0, 0x50dd140
NEW, OPEN, REFRESH = 0x4784130, 0x477dea0, 0x57d32a0
SAVE, PRETTY = 0x4773b90, 0x4783f20
RESETS = (0x59db700, 0x59db990)
MP, JSON, MP2, JSON2 = READERS = (0x4761d30, 0x477ad40, 0x4bd33e0, 0x526d450)


def require(ok, what):
    if not ok:
        raise ValueError(what)


class Image:
    def __init__(self, b):
        self.b = b
        require(b[:6] == b"\x7fELF\x02\x01" and unpack_from("<HH", b, 16) == (3, 62), "ELF64 PIE x86-64")
        sh = unpack_from("<Q", b, 40)[0]
        size, count, names = unpack_from("<HHH", b, 58)
        pool = unpack_from("<Q", b, sh + names*size + 24)[0]
        self.sec = {}
        for p in range(sh, sh + count*size, size):
            i, va, off, n = unpack_from("<I12xQQQ", b, p)
            q = pool + i
            self.sec[b[q:b.index(0, q)].decode()] = va, off, n
        h, p, n = self.sec[".eh_frame_hdr"]
        require(b[p:p+4] == bytes.fromhex("011b033b") and n == 12+8*unpack_from("<I", b, p+8)[0], "header")
        self.fde = {h+a: h+d for a, d in iter_unpack("<ii", b[p+12:p+n])}
        self.starts = sorted(self.fde)
        _, p, n = self.sec[".rela.dyn"]
        self.rel = {a: d for a, t, d in iter_unpack("<QQq", b[p:p+n]) if t == 8}

    def get(self, addr, n, section=".text"):
        a, p, size = self.sec[section]
        require(a <= addr <= a+size-n, f"{section} {addr:#x}")
        return bytes(self.b[p+addr-a:p+addr-a+n])

    def end(self, f):
        p = self.fde[f]
        size, delta, start, length = unpack_from("<IIiI", self.get(p, 16, ".eh_frame"))
        cie = self.get(p+4-delta, 25, ".eh_frame")
        require(cie[8:17] == b"\1zR\0\1\x78\x10\1\x1b" or
                (cie[8:14] == b"\1zPLR\0" and cie[18] == 0x9b and cie[24] == 0x1b), "CIE")
        require(size >= 12 and p+8+start == f and length > 0, "FDE")
        return f+length

    def owner(self, a, n):
        f = self.starts[bisect_right(self.starts, a)-1]
        require(f <= a and a+n <= self.end(f), f"FDE extent at {a:#x}")
        return f

    def op(self, pc, code):
        raw = bytes.fromhex(code)
        self.owner(pc, len(raw))
        require(self.get(pc, len(raw)) == raw, f"instruction {pc:#x}")

    def dest(self, pc, prefix):
        self.op(pc, prefix)
        end = pc+len(bytes.fromhex(prefix))+4
        self.owner(pc, end-pc)
        return end+unpack_from("<i", self.get(end-4, 4))[0]

    def string(self, slot):
        length, = unpack_from("<Q", self.get(slot+8, 8, ".data.rel.ro"))
        return self.get(self.rel[slot], length, ".rodata")


def derive(x):
    require(x.end(INVALID_LENGTH) == 0x4761424, "invalid_length FDE")
    slot = x.dest(0x47613cc, "488d05")
    require(x.string(slot) == DESC, "derive text")
    x.op(0x47613d3, "4889442408")  # expected slice address
    vt = x.dest(0x47613d8, "488d05")
    require(x.rel[vt+24] == 0x5c4f180, "Expected formatter")
    x.op(0x47613df, "4889442410")
    msg = b"\x0finvalid length \xc0\x0b, expected \xc0\0"
    require(x.get(x.dest(0x476140e, "488d35"), len(msg), ".rodata") == msg
            and x.dest(0x476141a, "e8") == 0x4761680, "invalid length")
    require(x.dest(0x4762aa4, "e8") == x.dest(0x476146d, "e9") == INVALID_LENGTH, "sequence error edges")


def fields(x):
    for f, p in zip(READERS, (0x476221d, 0x477aef3, 0x4bd38d2, 0x526d69c)):
        require(x.owner(p, 34) == f, "field reader")
        if f in (MP, MP2):
            x.op(p-20, "48837c24501b 4d89f7 752e 488b442448")
        else:
            x.op(p-12, "48837c24181b 752c")
        x.op(p-4, "f30f6f00")
        x.op(p+8, "f30f6f480b")
        lo, hi = x.dest(p, "660f7405"), x.dest(p+13, "660f740d")
        require(x.get(lo, 16, ".rodata") == KEY[:16] and x.get(hi, 16, ".rodata") == KEY[11:], "key")
        x.op(p+21, "660fdbc8 660fd7c1 3dffff0000")  # pand, pmovmskb, cmp
    # Also look for byte-at-a-time visitors without any literal address.
    cmps = [bytes([0x80, 0x7e, i, c] if i else [0x80, 0x3e, c]) for i, c in enumerate(KEY)]
    pattern = rb"(?:\x75.|\x0f\x85....)".join(map(re.escape, cmps))
    va, off, n = x.sec[".text"]
    hits = [va+m.start()-off for m in re.compile(pattern, re.S).finditer(x.b, off, off+n)]
    require(hits == [0x47614ac, 0x4810dac], "byte visitor census")
    for pc in hits:
        f = x.owner(pc, 1)
        require(x.end(f) == f+201, "byte visitor extent")
        x.op(f+2, "4883fa1b")
        x.op(f+191, "0f95c0")
    x.op(0x4773baa, "4989fc")
    x.op(0x4773d9f, "4c89e7")
    x.op(0x4783f3c, "4889fb")
    x.op(0x4773ccd, "4d8b2424")  # load word, one-entry map, named key, same word
    x.op(0x4773cd9, "ba01000000")
    x.op(0x4773d00, "4889e7 ba1b000000")
    x.op(0x4773d1f, "4c89e2")
    x.op(0x4783f5e, "c604017b")
    x.op(0x4783f7e, "ba1b000000 4889d9")
    for pc, dst in ((0x4773cde, 0x477be60), (0x4773d08, 0x4778560),
                    (0x4773d22, 0x47789c0), (0x4783f86, 0x4777cc0)):
        require(x.dest(pc, "e8") == dst, "writer call")
    require(x.dest(0x4773cf9, "488d35") == x.dest(0x4783f74, "488d35") == 0x7e1c4f, "writer key")


def state(x):
    op = x.op
    # Both file readers return the successful decoded word through rbx -> rdx.
    for f, text, mp in [(INIT, 0x47798c0, MP), (RELOAD, 0x5257fc0, MP2)]:
        require(x.dest(f+0x21e, "e8") == text and x.dest(f+0x29a, "e8") == mp, "reader branch")
        op(f+0x1e3, "4c89f0 4889da")
        op(f+0x223, "4889d3 4883f801 751d")
        op(f+0x29f, "807c246809 7520 488b5c2470")
        op(f+0x2be, "4531f6")
    for pc, fn in [(0x4784354, OPEN), (0x477df30, SAVE), (0x477dffa, INIT), (0x57d335e, RELOAD)]:
        require(x.dest(pc, "e8") == fn, "tracker edge")
    op(0x477deb4, "4889fb")
    op(0x477df06, "48c744244064000000")
    op(0x477df22, "488d7c2440")
    op(0x477dff1, "4c89f7 4c89fe 4889ea")
    op(0x477df8c, "48c7431864000000")
    op(0x477dfff, "4889d5 a801 7415")
    require(x.dest(0x477e02f, "0f81") == 0x477e107, "init branch")
    op(0x477e112, "48896b18")
    require(x.string(x.dest(0x47842ea, "488d0d")) == LABEL, "config path argument")
    fmt = b"\xc0\xc0\x17/file_mod_time_tracker/\xc0\x05.json\0"
    require(x.get(x.dest(0x4784301, "488d35"), len(fmt), ".rodata") == fmt, "path format")
    op(0x4784147, "4989fe")
    op(0x47842f1, "48898c24e0000000")
    op(0x4784308, "488d7c2430 488d9424c0000000")
    require(x.dest(0x4784315, "ff15") == 0x64df6e8 and x.rel[0x64df6e8] == 0x141e3a0, "format call")
    op(0x478431b, "0f10442430 0f29842470010000")
    op(0x4784328, "488b442440 4889842480010000 c684248801000001")
    op(0x4784344, "488dbc24c0000000 488db42470010000")
    # Track bytes [0x10,0x20) through xmm1. Lane +8 holds the word.
    op(0x4784361, "0f108c24d0000000")
    op(0x4784381, "0f298c2480010000")
    op(0x47844e9, "0f288c2480010000")
    op(0x478450b, "410f114e38 410f114628")
    for f in RESETS:
        op(f+7, "4889fb")
        op(f+0x211, "31c0 483b4328 7010 488d7b28")
        loc = x.dest(f+0x21d, "488d35")
        require(x.string(loc) == RATE and unpack_from("<II", x.get(loc+16, 8, ".data.rel.ro")) == (131, 20),
                "limiter source")
        require(x.dest(f+0x224, "e8") == REFRESH, "refresh edge")
        for pc, off in ((0x4784465, 0x128), (0x47844a1, 0x170), (0x4784524, 0x1a0), (0x4784561, 0x1d0)):
            disp = off.to_bytes(4, "little")
            op(pc, "410f1186"+disp.hex())
            require(b"\x48\x8b\xbb"+disp in x.get(f, x.end(f)-f), "holder layout")
    op(0x57d32b4, "4889fb")
    op(0x57d32dd, "4c8b6308 4c8b6b10")
    op(0x57d3355, "4c89e7 4c89ee 4c89f2")
    op(0x57d3363, "a801")
    require(x.dest(0x57d3365, "0f84") == 0x57d3420, "reload success")
    op(0x57d3420, "48895318")
    op(0x59db3b7, "4989fe")
    op(0x59db525, "f2410f594e08")  # distinct floating-point multiplier
    op(0x59db565, "493b4628")
    op(0x59db573, "49837e6000 747e")
    op(0x59db5fb, "49f76640 7028 4939c4 7623")


def census(x):
    # Expected incoming references by FDE, including multiplicities.
    tag, seq, dispatch = 0x4761430, 0x480c6f0, 0x4762e80
    fmt1, fmt2 = 0x47831a0, 0x5942610
    first = [0x4782470, 0x4782550, 0x47825c0, 0x47826b0, 0x4782720, 0x4782820,
             0x47828a0, 0x47829a0, 0x4782a80, 0x4782b80, 0x4782cf0, 0x4782e40,
             0x4782ec0, 0x4782f40, 0x4782fb0]
    second = [0x587afd0, 0x5884940, 0x58af5f0]
    want = {
        INVALID_LENGTH: [tag, MP], tag: [MP], seq: [MP2], 0x47614a0: [MP]*2, 0x4810da0: [MP2]*2,
        MP: [INIT], MP2: [RELOAD], JSON: [0x47798c0], JSON2: [0x5257fc0],
        0x47798c0: [INIT], 0x5257fc0: [RELOAD], PRETTY: [SAVE], SAVE: [OPEN],
        INIT: [OPEN], RELOAD: [REFRESH], OPEN: [NEW], REFRESH: RESETS,
        fmt1: [], fmt2: [], dispatch: [], 0x64eb118: [MP, MP2],
        0x6496e58: [JSON], 0x64a4688: [JSON2], 0x6497498: first, 0x64b4970: second,
        0x7e1c28: [fmt1, fmt2], 0x451970: READERS, 0x4558d0: READERS,
        0x7e13ab: [MP]*2, 0x7e1a0c: [JSON]*2, 0x90fc29: [MP2]*2, 0x920413: [JSON2]*2,
        0x7e1c4f: [SAVE, PRETTY], 0x6497658: [NEW], 0x64b6f68: RESETS,
        0x6496320: [INVALID_LENGTH], 0x6496da0: [JSON], 0x64997a8: [seq, MP2], 0x64a4178: [JSON2],
    }
    for i, f in enumerate(first):
        want[f] = [MP if i in (2, 3, 11) else dispatch] * (2 if i in (2, 4, 5) else 1)
    for i, f in enumerate(second):
        want[f] = [MP2] * (2 if i == 0 else 1)
    ptr = {0x6496320: 0x7e13c6, 0x6496da0: 0x7e1a27, 0x64997a8: 0x90fc44, 0x64a4178: 0x92042e,
           0x6496e70: fmt1, 0x64974b0: fmt1, 0x64a46a0: fmt2, 0x64b4988: fmt2,
           0x6497658: 0x7e1c6a, 0x64b6f68: 0x439f4a, 0x64eb118: dispatch}
    for f in (fmt1, fmt2):
        require(x.dest(f+11, "488d35") == 0x7e1c28 and x.get(0x7e1c28, 18, ".rodata") == NAME, "short name")
        x.op(f+18, "ba12000000 ffe0")
    require(all(x.rel[vt+24] == 0x5c4f180 for vt in (0x6496330, 0x6496db0, 0x64978f8, 0x64a4058)),
            "shared Expected formatter")
    for slot in (0x6496320, 0x6496da0, 0x64997a8, 0x64a4178):
        require(x.string(slot) == DESC, "description length and contents")
    for pattern, count in ((b"AlertConfig", 5), (DESC, 4), (KEY, 5), (KEY[:16], 6),
                           (KEY[11:], 6), (LABEL, 1), (RATE, 1)):
        addrs = [m.start() for m in re.finditer(pattern, x.b)]
        require(len(addrs) == count, "literal census")
        for va in addrs:
            require(x.get(va, len(pattern), ".rodata") == pattern, "literal mapping")
            want.setdefault(va, [])
    for a in ptr:
        want.setdefault(a, [])
    require({a: d for a, d in x.rel.items() if d in want} == ptr, "relative slot census")
    require(all(not 0x14c2a40 <= f < 0x15ed954 for fs in want.values() for f in fs), "T1")
    return Counter((f, d) for d, users in want.items() for f in users), want.keys()


def refs(x, targets):
    # Screen every possible ModRM mod=00 r/m=101 and E8/E9, then check actual forms.
    va, p, size = x.sec[".text"]
    for m in re.compile(rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d\xe8\xe9]").finditer(x.b, p, p+size-4):
        i = m.start()
        dest = va+i-p+5+unpack_from("<i", x.b, i+1)[0]
        if dest not in targets:
            continue
        if dest < va:  # literals
            prefix = b"\x66\x0f\x74" if dest in (0x451970, 0x4558d0) else b"\x48\x8d"
        elif dest < va+size:
            require(x.b[i] in (0xe8, 0xe9), "unexpected code pointer")
            prefix = b""
        elif dest == 0x64eb118:
            require(x.b[i] == 0x15, "indirect call")
            prefix = b"\xff"
        else:
            prefix = b"\x48\x8d"
        require(x.b[i-len(prefix):i] == prefix, f"unclassified reference to {dest:#x}")
        pc = va+i-p-len(prefix)
        yield x.owner(pc, len(prefix)+5), dest


def match(expected, seen):
    require(seen == expected, f"xrefs extra={seen-expected} missing={expected-seen}")


def sources(root, x, seen):
    meta = json.loads((root/"research/components.json").read_bytes())
    crates = {s.encode() for s in meta["known_first_party_crates"]}
    owners = [c["id"] for c in meta["components"] if "net_utils/*" in c["patterns"]]
    rules = root/"research/work-items/RE-001-node115-ownership-rules"
    travels = {s.split(b"\t")[0] for s in (rules/"travelling-lines.tsv").read_bytes().splitlines()}
    require(owners == ["transport"] and RATE not in travels, "component path or traveling file")
    data, _, size = x.sec[".data.rel.ro"]
    ro, _, span = x.sec[".rodata"]
    lines = {}
    for a, u in x.rel.items():
        if data <= a <= data+size-24 and ro <= u < ro+span:
            n, line, col = unpack_from("<QII", x.get(a+8, 16, ".data.rel.ro"))
            if 4 <= n <= min(240, ro+span-u) and line and col:
                path = x.string(a)
                if path.endswith(b".rs") and path.split(b"/")[0] in crates:
                    lines[a] = path
    # Direct Location LEAs in the typed paths and within 20 kB of either writer.
    typed = {f for f, dest in seen}
    low = bisect_right(x.starts, SAVE-20000)-1
    high = bisect_right(x.starts, x.end(PRETTY)+20000)
    home = {}
    for f in typed | set(x.starts[low:high]):
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", x.get(f, x.end(f)-f)):
            path = lines.get(x.dest(f+m.start(), m.group().hex()))
            if path and path not in travels and not path.startswith((b"base/", b"global_constants/", b"l1/src/qtys/", b"l1/src/asset/")):
                home.setdefault(f, set()).add(path)
    require({f: home[f] for f in typed & home.keys()} == {f: {RATE} for f in RESETS}, "own files")
    for f, bounds in [(SAVE, (0x47710e0, None)), (PRETTY, (0x4781880, 0x4784e90))]:
        left = max((a for a in home if 0 <= f-x.end(a) <= 20000), default=None)
        right = min((a for a in home if 0 <= a-x.end(f) <= 20000), default=None)
        require((left, right) == bounds and all(p.startswith(b"net_utils/") for a in bounds if a for p in home[a]), "writer anchors")
        print(f"writer {f:#x} 20k left={hex(left)} right={hex(right) if right else 'none'}")
    print("holder net_utils/src/rate_limiter.rs:131:20 ->", owners[0])


def registry(root, x):
    shard = "research/byte-windows/harness-rematch-01.json"
    require(shard in json.loads((root/"research/byte-windows.json").read_bytes())["shards"], "inactive shard")
    row, = [w for w in json.loads((root/shard).read_bytes())["windows"] if w["start"] == INVALID_LENGTH]
    target = x.get(INVALID_LENGTH, x.end(INVALID_LENGTH)-INVALID_LENGTH)
    original = "44f9d8cbb42b250e3900a7161b99f94bd2458888eb69b72178f42c883a7a0038"
    require(row["prior_candidate"]["source"]["body_sha256"] == original, "original Rust body")
    for stage, w, count in (("original", row["prior_candidate"], 79), ("target-assisted", row, 100)):
        s = w["source"]
        with (root/s["path"]).open("rb") as file:
            file.seek(s["offset"])
            raw = file.read(s["length"])
        require(w["target"] == "node115" and w["end"] == x.end(INVALID_LENGTH) and len(raw) == 100
                and sha256(raw).hexdigest() == s["body_sha256"]
                and sha256(target).hexdigest() == w["target_body_sha256"], "window provenance")
        diff = [i for i in range(100) if raw[i] != target[i]]
        require(100-len(diff) == count, "raw count")
        print(stage, s["path"], s["offset"], s["body_sha256"], f"raw={count}/100 diff={diff}")
    print("registry", row["component"], row.get("dependency"), "context only")


def controls(x, expected, seen):
    # Raw operand substitutions after authentication, independent of the digest check.
    va, off, _ = x.sec[".text"]
    require(x.string(0x6497c68) == b"struct AbciStateDe with 1 element", "length-matched decoy")
    for fn, pc, change, reason in [
        (derive, 0x47613cf, (0x6497c68-0x47613d3).to_bytes(4, "little"), "derive text"),
        (fields, 0x4762221, (0x4558d0-0x4762225).to_bytes(4, "little", signed=True), "key"),
        (state, 0x477dffb, (SAVE-0x477dfff).to_bytes(4, "little", signed=True), "tracker edge"),
        (state, 0x478450f, b"\x28", "instruction 0x478450b"),
        (state, 0x59db920, (0x64b0c18-0x59db924).to_bytes(4, "little"), "limiter source"),
        (state, 0x57d3423, b"\x20", "instruction 0x57d3420"),
        (state, 0x59db5fe, b"\x08", "instruction 0x59db5fb"),
    ]:
        p = off+pc-va
        saved = x.b[p:p+len(change)]
        try:
            x.b[p:p+len(change)] = change
            fn(x)
        except ValueError as exc:
            require(str(exc) == reason, "unexpected rejection")
            print(f"reject {pc:#x} -> {change.hex()} ({reason})")
        else:
            raise ValueError("missed corruption")
        finally:
            x.b[p:p+len(change)] = saved
    try:
        match(expected, seen+Counter({(0x14c2a40, RELOAD): 1}))
    except ValueError:
        print("reject additional base -> reload edge (synthetic)")
    else:
        raise ValueError("accepted extra user")


EXPECTED_README_MD_EXACT = ['# RE-001 #3911 · Who owns the AlertConfig diagnostic at `0x47613c0`?', '', '**Transport, probable under R1 and T3.** The body holds the derive text', 'directly. Every identified read and write of this one-field configuration', "converges on the rate limiter through a generic file tracker. The holder's", 'own line and field layout support transport. T3 alone gives probable', 'strength. This is a bounded owner recommendation for one body.', '', 'Linux x86-64 hl-node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference checkout `3a2ab957b183a2955a8848616ff36a956d078d9c`.', 'Addresses are ELF virtual addresses before loading, ends exclusive.', '', '## What changed in the evidence', '', 'The [scope audit](../RE-001-node115-identity-gate-scopes/README.md) correctly', 'questions the reviewed T4 row. Its two registrations cannot independently', 'establish ownership. The [earlier holder check](../RE-001-i11362-alert-holder/README.md)', 'followed a JSON refresh and left the holder set open. This replay also traces', 'the disputed MessagePack diagnostic, both initial readers, both reload readers,', "the two writer paths and the constructor's copy into the receiver. It checks", 'the incoming references for this set, including alternate error paths.', '', 'The [active shard](../../byte-windows/harness-rematch-01.json) still lists', '`node115-harness-rematch-01-47613c0` under foundation/vendored-crates.', 'The [original compiler record](../RE-002-node115-harness-rematch-01/census.json)', 'at records[494] had four of six reference agreements. Its body agrees on', '79/100 bytes, as in the generated catalogue and the audit. The active row', 'uses [prior target-assisted placement](../RE-006-i3911-transport-scope-placement/README.md)', 'and agrees on 100/100. [offline.log](offline.log) gives both hashes, offsets', 'and raw differences. No new placement, masks, byte credit, registry edit', 'or gate change. The component identity flag in research/progress.json is false.', '', '## Binary observations', '', '* The FDE is `0x47613c0..0x4761424`. At `0x47613cc`, LEA selects', '  `0x6496320`. Its relative relocation points to `0x7e13c6` and its length', '  is 33, exactly `struct AlertConfig with 1 element`. The next LEA supplies', '  the Expected table at `0x6496330` with formatter `0x5c4f180`. The format', '  at `0x44a7ff` says invalid length. The MessagePack reader calls this body', "  at `0x4762aa4` and reaches it through `0x4761430`'s jump at `0x476146d`.", '* All four decoders require length 27 and compare bytes 0–15 and 11–26', '  against `0x451970` and `0x4558d0`. Together they cover', '  `bucket_limit_mult_threshold`. Two additional bytewise comparisons at', '  `0x47614a0` and `0x4810da0` cover the same key.', '', '| File reader | MessagePack | JSON entry → decoder | Success destination |', '| --- | --- | --- | --- |', '| Initial `0x47735e0` | `0x4761d30` | `0x47798c0 → 0x477ad40` | `0x477e112` stores saved RDX at tracker +0x18 |', '| Refresh `0x50dd140` | `0x4bd33e0` | `0x5257fc0 → 0x526d450` | `0x57d3420` stores RDX at tracker +0x18 |', '', '* The constructor `0x4784130` formats the label `ip_rate_limiter_alert_config`', '  for the tracker JSON path. At `0x4784354` it calls `0x477dea0` with output', '  at rsp+0xc0. The default is 100. The save at `0x4773b90` and its pretty', '  serializer `0x4783f20` use the remaining full key at `0x7e1c4f`.', '  On initialization, XMM1 takes tracker bytes 16–31 from rsp+0xd0 via', '  rsp+0x180 to receiver +0x38 at `0x478450b`. The high word lands at +0x40.', '* Both resets (`0x59db700`, `0x59db990`) pass receiver +0x28 and Location', '  `0x64b6f68` to `0x57d32a0`. Reload therefore updates +0x28+0x18 = +0x40.', '  Four more offsets agree between construction and resets (+0x128, +0x170,', '  +0x1a0, +0x1d0). Charge tests +0x28 and uses unsigned MUL at `0x59db5fb`', '  with +0x40. MULSD at `0x59db525` uses the separate double at +8.', '', 'The reconstruction corroborates this distinction. [file.rs](../../../src/net-utils/src/rate_config/file.rs#L16)', 'extracts a u64 at line 58. [rate_config.rs](../../../src/net-utils/src/rate_config.rs#L61)', 'keeps that factor. [rate_limiter.rs](../../../src/net-utils/src/rate_limiter.rs#L68)', 'holds the optional source separately from the same-named f64 setting,', 'refreshes it at line 131 and multiplies at line 180. These are independent', 'models. Their names cannot establish the original Rust declaration.', '', '## Applying the [rules](../RE-001-node115-ownership-rules/rules.md)', '', 'R1 applies before library classification. The complete type description', 'is inside this specialization. The reference screen finds no T1 base', 'instance. Only the pretty writer has two transport anchors within 20,000', 'bytes. Save lacks a right anchor. T2 requires two units. No own-file line', 'was found on an AlertConfig reader, writer or method.', '', 'For T3, look through the generic tracker. Its base lines travel. The two', 'reset methods themselves hold `net_utils/src/rate_limiter.rs:131:20`', "at the receiver's tracker field. That file is absent from", '[travelling-lines.tsv](../RE-001-node115-ownership-rules/travelling-lines.tsv)', 'and [components.json](../../components.json) assigns net_utils/* to', 'transport. This identifies the holder by its methods and state. Neither', 'the caller labels nor the reviewed row supply the decision. No other', 'holder or direct state carrier surfaced in this screen.', '', '## Reproduce and limits', '', 'Static inspection used Python 3.12.14, Capstone 5.0.7 (x86-64 Intel) and', "pyelftools 0.33. Replay uses only Python's standard library, reads the", 'pinned files and checks individual FDEs against the header and CIE.', 'Run from the repository root after including the packet. For an isolated', 'packet, pass `--root` with the absolute checkout path to verify.py.', '', '```sh', 'set -eo pipefail', 'd=research/work-items/RE-001-node115-transport-alert-dec27', 'python3 -B "$d/verify.py" | cmp - "$d/offline.log"', '(cd "$d" && sha256sum -c MANIFEST.sha256)', '```', '', 'The verifier checks five name occurrences, five full keys, the SIMD spans,', 'bytewise visitors and 11 relative slots. The full .text screen tests E8/E9', 'and RIP-relative disp32 ending the instruction against 77 addresses.', 'It checks 93 references in 39 FDEs including 18 error helpers using the', "short name's two formatters and the shared MessagePack dispatch slot `0x64eb118`.", 'The source screen checks direct Location LEAs in those FDEs and around', 'both writers. Seven in-memory changes after the digest check must fail,', 'including an equal-length AbciStateDe descriptor, wrong key half, swapped', 'reader, displaced constructor lane, base source, wrong reload store and', 'the floating-point field. A synthetic extra base user also fails.', '', 'The census covers these recognizable encodings. It cannot rule out erased', 'or inlined uses without these anchors, computed pointers, other instruction', 'forms or unrecognized holders. The next check is whether any such path', 'retains the same typed value outside the limiter. No captured program ran.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main(root):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    path = "artifacts/node/115/hl-node"
    b = bytearray((root/path).read_bytes())
    pin, = [r for r in json.loads((root/"provenance/artifacts.json").read_bytes())["files"] if r["path"] == path]
    require(len(b) == pin["size"] and sha256(b).hexdigest() == pin["sha256"] == SHA, "node #115")
    print(ID, "RE-001 #3911 Linux x86-64 node #115", SHA)
    print(f"replay: python3 -B research/work-items/{ID}/verify.py")
    x = Image(b)
    registry(root, x)
    derive(x)
    fields(x)
    state(x)
    expected, targets = census(x)
    seen = Counter(refs(x, targets))
    match(expected, seen)
    print(f"screen {len(targets)} addresses, {sum(seen.values())} references from {len({f for f,d in seen})} FDEs")
    for pc, n in ((0x47613cc, 7), (0x4762aa4, 5), (0x477e112, 4), (0x478450b, 5),
                  (0x57d3420, 4), (0x59db919, 16), (0x59dbba9, 16), (0x59db5fb, 11)):
        print(f"{x.owner(pc,n):#x}..{x.end(x.owner(pc,n)):#x}  {pc:#x} {x.get(pc,n).hex()}")
    print("derive", hex(INVALID_LENGTH), hex(x.end(INVALID_LENGTH)), x.string(0x6496320).decode())
    print(KEY.decode(), "readers", *(hex(f) for f in READERS))
    print("initial +0x38+8 = reload +0x28+0x18 = integer MUL +0x40, separate MULSD +8")
    sources(root, x, seen)
    controls(x, expected, seen)
    require(sha256(b).hexdigest() == SHA, "control restoration")
    print("PASS R1 / T3 transport probable within screened uses. No placement or gate change.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    main(parser.parse_args().root.resolve())
