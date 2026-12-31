"""RE-001 #3914. Compare the 6201-byte Rust tracker with the node in its exchange caller."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
G = runpy.run_path(str(HERE.parent / "RE-010-node115-exchange-global-vote/verify.py"))
C = runpy.run_path(str(HERE / "cleanup.py"))
require, START, SHA = C["require"], C["START"], C["SHA"]
x = G["x"]
LINK = 0x10000000


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def link():
    t = C["uc"].load_target()
    obj = read("ordered")
    doc = C["TRACKER"]["report"](t, obj, read("control"))
    require(doc == read("records"), "calls")
    details = C["report"](t, obj | read("metadata"))
    require(details == read("cleanup"), "paths")
    pairs = doc["candidate"]["calls"]
    require(len(pairs) == 65 and len(obj["fields"]) == 66, "field count")
    refs = {}
    for _, _, _, _, dest, name in pairs:
        require(refs.setdefault(name, int(dest, 16)) == int(dest, 16), "call target")
    for _, _, dest, name, *_ in details["locations"]:
        require(refs.setdefault(name, int(dest, 16)) == int(dest, 16), "data target")
    code = bytearray.fromhex(obj["body"])
    require(set(refs) == {f[3] for f in obj["fields"]}, "unbound field")
    for at, k, add, sym in obj["fields"]:
        require(k in (2, 4, 9) and add == -4 and code[at:at+4] == bytes(4), "field")
        struct.pack_into("<i", code, at, refs[sym]+add-(LINK+at))
    print("probe", len(code), "bytes", len(obj["fields"]), "fields", sha256(code).hexdigest())
    return bytes(code), pairs


class Tracker(G["Trace"]):
    def __init__(self, image, pairs, code=None):
        self.code = code
        self.visits = []
        self.edges = {LINK+p[2] if code else START+p[0]: i for i, p in enumerate(pairs, 1)}
        super().__init__(image)

    def read_code(self, va, count):
        if self.code and LINK <= va < LINK+len(self.code):
            return self.code[va-LINK:va-LINK+count]
        return super().read_code(va, count)

    def step(self, row):
        if row.va in self.edges:
            self.visits.append(self.edges[row.va])
        pc = super().step(row)
        # The interpreter already pushed the original return address.
        # Only the compiled run redirects this edge. Both use the same callees.
        if self.code and pc == START:
            require(row.va == 0x2699767, "tracker parent")
            return LINK
        return pc

    def submit(self, *args, **kwargs):
        self.visits.clear()
        return super().submit(*args, **kwargs)


class Modes(Tracker):
    def __init__(self, *args):
        super().__init__(*args)
        # Both payloads are inline. Follow their actual clone and drop branches.
        self.real = self.real | {0x2936420, 0x29329b0}
        self.payload = 0
        self.sent = []
        apply = self.calls[0x28cd7a0]

        def dispatch(c):
            self.sent.append(self.setting(c.regs[x.RSI]))
            apply(c)

        self.calls[0x28cd7a0] = dispatch

    def setting(self, addr):
        m = self.memory
        kind = m.read(addr+8, 8)
        return m.read(addr, 8), kind, m.read(addr+16, 8) if kind == 3 else 0

    def run(self, entry, *args, **kwargs):
        if entry == G["ENTRY"]:
            self.memory.write(G["ACTION"]+16, 8, self.payload)
            self.sent.clear()
        return super().run(entry, *args, **kwargs)

    def state(self):
        m = self.memory
        if not m.read(G["ROUND"]+24, 8):
            return []
        bucket = m.read(G["ROUND"]+8, 8)
        node = m.read(bucket+248, 8)
        return [self.setting(node+0x2c0+i*240) for i in range(m.read(bucket+264, 8))]

    def support(self, settings, member):
        keys = self.state()
        m = self.memory
        result = ["0"]*len(settings)
        if keys:
            node = m.read(m.read(G["ROUND"]+8, 8)+248, 8)
            for i, key in enumerate(keys):
                at = node+i*64
                validators = G["ring"](m, at, 32)
                listed = G["ring"](m, at+32, 20)
                require(listed in ([], [member]) and validators == sorted(set(validators))
                        and all(v == bytes([v[0]])*32 and v[0] in (1, 2) for v in validators),
                        "signer identifiers")
                result[settings.index(key)] = str(sum(v[0] for v in validators)+4*len(listed))
        return "".join(result)


def scenarios():
    probe = runpy.run_path(str(HERE.parent / "RE-001-i3914-tracker-modes-115/replay.py"))
    cpu = probe["Reader"](probe["C"]["V"]["R"]["E"].Image())
    settings = []
    for key in ("kkk", "mmm"):
        for text in ('"e"', '"n"', '"t"', '{"m":0}', '{"m":18446744073709551615}'):
            result, _ = cpu.trial(key, probe["ACTION"], '{"' + key + '":' + text + '}')
            require(result != "error", "JSON mode")
            tag, mode, number = (cpu.memory.read(probe["OUT"]+i, 8) for i in (0, 8, 16))
            settings.append((tag, mode, number if mode == 3 else 0))
    require(settings == sorted(set(settings)) and len(settings) == 10, "mode keys")
    return settings


def setting_votes(trace, settings, winner, chain, first):
    trace.reset(chain)
    a, b = bytes([1])*20, bytes([2])*20
    member = trace.members[int(chain != 3)][0]
    results = []
    pending = set()
    order = settings[winner:] + settings[:winner]
    # Support all candidates, repeat the chosen one, then supply each missing role.
    extra = [member, b] if first else [b, member]
    submissions = [(a, key) for key in reversed(order)] + [(v, order[0]) for v in [a, *extra]]
    for i, (voter, key) in enumerate(submissions):
        tag, mode, trace.payload = key
        out = trace.submit((a, b), (2, 1), voter, tag, mode)
        final = i == len(submissions)-1
        pending.add(key)
        require(trace.sent == ([order[0]] if final else []), "selection")
        require(trace.state() == ([] if final else sorted(pending)), "pending modes")
        voter_id = (a, b, member).index(voter)+1
        chosen = settings.index(trace.sent[0]) if trace.sent else -1
        row = (chain, i, voter_id, settings.index(key), chosen, trace.support(settings, member))
        results.append([out, trace.state(), list(trace.sent), list(trace.visits), row])
    return results


def decided(trace, settings, index, chain, listed, kind):
    trace.reset(chain)
    a, b = bytes([1])*20, bytes([2])*20
    member = trace.members[int(chain != 3)][0]
    choice, other = settings[index], settings[(index+1) % len(settings)]
    for key in ([other] if kind == "missing" else [choice, other]):
        tag, mode, trace.payload = key
        trace.submit((a, b), (2, 1), a, tag, mode)
    m = trace.memory
    bucket = m.read(G["ROUND"]+8, 8)
    require(m.read(bucket, 8) == 134, "open")
    # Supply a pre-decided row. The missing case deliberately omits the selected key.
    m.put_bytes(bucket, struct.pack("<3Q", *choice)+bytes(216))
    tag, mode, trace.payload = other if kind == "conflict" else choice
    out = trace.submit((a, b), (2, 1), member if listed else b, tag, mode)
    require(trace.setting(bucket) == choice and not trace.sent and
            trace.state() == sorted((choice, other)), "retained decision")
    support = trace.support(settings, member)
    initial = int(kind != "missing")
    added = 0 if kind == "conflict" else (4 if listed else 2)
    require(int(support[index]) == initial+added and
            support[(index+1) % len(settings)] == "1", "support after decision")
    require(30 not in trace.visits and 33 not in trace.visits, "unexpected quorum test")
    return out, support, list(trace.visits)


def limit(trace, row):
    observed = G["cap_case"](trace, row["prior"], row["listed"], row["foreign"], row["existing"])
    if trace.code:
        # cap_case's two coverage flags refer to the node's instruction addresses.
        observed.update(reached_entry=LINK+0x106f in trace.seen, checked_count=LINK+0x1060 in trace.seen)
    return observed


def flip(code, offset, before, after):
    require(code[offset] == before, "mutation site")
    return code[:offset] + bytes([after]) + code[offset+1:]


def controls(image, pairs, code, settings):
    # Invert the test after the second quorum check. The first vote must stay pending.
    mutant = Modes(image, pairs, flip(code, 0x1276, 0x84, 0x85))
    try:
        setting_votes(mutant, settings, 0, 3, True)
    except ValueError as exc:
        require(str(exc) == "selection", "wrong selection failure")
    else:
        raise ValueError("undetected quorum change")
    print("detected reversed post-insertion quorum test")


def replay():
    code, pairs = link()
    image = G["o"].elf.load_image(expected=SHA)
    require(G["RECORD"] == START and G["TARGET"] == SHA, "tracker target")
    expected = json.loads((G["HERE"]/"records.json").read_bytes())
    settings = scenarios()
    ref, alt = Tracker(image, pairs), Tracker(image, pairs, code)
    streams = {key: sha256() for key in ("inputs.txt", "target.txt", "calls", "settings")}
    counts = Counter()
    n = 0
    for (line, result, seq, step), (other, actual, i, j) in zip(
            G["compare_cases"](ref), G["compare_cases"](alt), strict=True):
        require((line, result, seq, step) == (other, actual, i, j), f"tracker {seq}/{step}")
        require(ref.visits == alt.visits, f"calls {seq}/{step}")
        n += 1
        streams["inputs.txt"].update((line+"\n").encode())
        streams["target.txt"].update((result+"\n").encode())
        streams["calls"].update(bytes(ref.visits)+b"\0")
        counts.update(ref.visits)
    require(n == expected["submissions"] and seq+1 == expected["sequences"], "stream size")
    for name in ("inputs.txt", "target.txt"):
        require(streams[name].hexdigest() == expected["streams"][name], "exchange transcript")
    print(n, "submissions in", seq+1, "sequences", sum(counts.values()), "tracker calls", flush=True)

    lines = ["chain step voter action winner support"]
    node, probe = Modes(image, pairs), Modes(image, pairs, code)
    for chain in (0, 3):
        for first in (False, True):
            for winner in range(len(settings)):
                a, b = (setting_votes(t, settings, winner, chain, first) for t in (node, probe))
                require(a == b, "mode replay")
                for row in a:
                    counts.update(row[-2])
                    lines.append(" ".join(map(str, row[-1])))
                streams["settings"].update(json.dumps(a, separators=(",", ":"), sort_keys=True).encode())
    print("40 competing settings rounds, 520 submissions, ten distinct winning payloads", flush=True)
    text = "\n".join(lines)+"\n"
    require(text == (HERE / "settings.txt").read_text(), "settings transcript")
    for index in range(len(settings)):
        for chain in (0, 3):
            for listed in (False, True):
                for kind in ("same", "conflict", "missing"):
                    a, b = (decided(t, settings, index, chain, listed, kind) for t in (node, probe))
                    require(a == b, "decision replay")
                    counts.update(a[-1])
                    streams["settings"].update(json.dumps(a, separators=(",", ":"), sort_keys=True).encode())
    print("120 pre-decided trials, 40 each matching, conflicting and missing", flush=True)
    controls(image, pairs, code, settings)
    for row in expected["limits"]:
        a, b = [limit(t, row) for t in (ref, alt)]
        require(a == b and dict(a, rust=a["after"]) == row, "cap projection")
        require(ref.visits == alt.visits, "cap calls")
        counts.update(ref.visits)
        streams["calls"].update(bytes(ref.visits)+b"\0")
        print(a, len(ref.visits), "calls", flush=True)
    # A stricter cut-off suppresses the 2200th new candidate.
    bad = Tracker(image, pairs, flip(code, 0x1065, 0x97, 0x96))
    last = limit(bad, dict(prior=2199, listed=False, foreign=0, existing=False))
    require(last["after"] == 2199 and not last["reached_entry"], "cap control")
    print("detected reduction of the limit to 2199")
    print(len(counts), "of 65 tracker call sites", sum(counts.values()), "visits")
    print("site counts", sorted(counts.items()))
    for name, h in streams.items():
        print(name, h.hexdigest())


if __name__ == "__main__":
    print("node #115", SHA)
    replay()
