"""RE-001 #3914. Static traversal of two JSON modes under the L1 quorum tracker."""
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

PRIOR = HERE.parent / "RE-001-i3914-reader-operands-115"
C = runpy.run_path(str(PRIOR / "calls.py"))
uc, require = C["uc"], C["require"]
import x86_115 as x

ACTION, QUORUM, STATE = 0x4730610, 0x3678140, 0x405be20
MODES = {"kkk": (0x46b79c0, 124), "mmm": (0x46af290, 126)}
DE = x.HEAP_BASE
OUT, SRC, ERROR = DE+128, DE+512, DE+2048


def error(cpu):
    ptr = ERROR + 64*cpu.allocated
    cpu.allocated += 1
    cpu.errors.add(ptr)
    cpu.memory.write(ptr+24, 8, 1)  # Already positioned.
    cpu.regs[x.RAX] = ptr


def string_error(cpu):
    error(cpu)
    ptr = cpu.regs[x.RDI]
    cpu.memory.write(ptr, 8, 2)
    cpu.memory.write(ptr+8, 8, cpu.regs[x.RAX])


def release(cpu):
    r = cpu.regs
    require((r[x.RSI], r[x.RDX]) == (40, 0), "error release")
    cpu.errors.remove(r[x.RDI])


def copy(cpu):
    r = cpu.regs
    require(r[x.RDX] in (224, 240, 248, 256, 272, 288), f"copy size {r[x.RDX]}")
    cpu.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
    r[x.RAX] = r[x.RDI]


class Reader(x.Machine):
    def __init__(self, image):
        super().__init__(x.load_image())
        self.real = {
            ACTION, QUORUM, *[address for address, _ in MODES.values()],
            0x3f7e110, 0x3fbacb0, 0x3f7d580, 0x468f3a0, 0x5c51b90, 0x5c571d0,
            0x3ef20f0, 0x5c55f50, 0x5c567c0, 0x3f7b020, 0x3fb6e50, 0x3fb87b0,
            0x3fd2750, 0x3ef3110, 0x3ef2440, 0x5c56b60, 0x3c7b1d0, 0x3eebc00,
            0x3f479f0, 0x37aabf0, 0x3f536d0, 0x3f4cb30, 0x3cc0bb0, 0x4563390,
            0x3ef3560, 0x3ef34a0, 0x4671240, 0x3ef2820, 0x46ed610, 0x36ddf40,
        }
        self.memory.statics.update({a: p for a, p in image.got.items() if isinstance(p, int)})
        self.calls.update(dict.fromkeys((0x3ef1a90, 0x3ef3450, 0x3ef2ab0,
                                         0x45a8fe0), error))
        self.calls[0x5c56600] = string_error
        self.slots.update(dict.fromkeys((0x5c54bd0, 0x5c54c30), error))
        require(image.got[0x64df508] == "import:memcpy", "memcpy slot")
        self.memory.statics[0x64df508] = 0x64df508
        self.slots[0x64df508] = copy
        self.slots[0x635de30] = release

    def trial(self, key, start, text):
        buf = text.encode()
        require(len(buf) <= 256, "source limit")
        child, outer = MODES[key]
        self.seen.clear()
        self.allocated = 0
        self.errors = set()
        m = self.memory
        m.reset(4096)
        m.put_bytes(DE, struct.pack("<9QBB", 256, DE+1024, 0, SRC, len(buf), 0, 0, 0, 0, 0, 128))
        m.put_bytes(SRC, buf)
        self.run(start, {x.RDI: OUT, x.RSI: DE})
        entries = {a for a, _ in MODES.values()} & self.seen
        require(entries == {child} and m.read(DE+73, 1) == 128, "mode route or depth")
        first, second, third = (m.read(OUT+i, 8) for i in (0, 8, 16))
        tag, value = (first, second) if start == child else (second, third)
        cursor = m.read(DE+40, 8)
        failure = {ACTION: 134, QUORUM: 135, STATE: 135}.get(start, 4)
        if first == failure:
            require(self.errors == {second}, f"missing error {second} {self.errors}")
            return "error", cursor
        require(not self.errors and (start == child or first == outer) and tag < 4, "tag")
        return f"{tag} {value if tag == 3 else 0} {cursor}", cursor


def fixtures():
    for k in "entm":
        yield f'"{k}"'
        yield f'"\\u00{ord(k):02x}"'
        yield f'{{"{k}":null}}'
        yield f'{{"{k}":{{}}}}'
        yield f'{{"{k}":[]}}'
        yield f'{{"{k}":0}}'
    for value in (0, 1, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**53-1, 2**53+1,
                  2**63-1, 2**63, 2**64-2, 2**64-1, 2**64, -1, "-0", "01", "1.0",
                  "1e2", '"1"', "true", "false", "[]"):
        yield '{"m":' + str(value) + '}'
    yield from ('  "e"  ', ' { "m" : 12 } ', '{"\\u006d":42}', '"x"', '"M"', '""',
                '{}', '{"x":null}', '{"e":null,}', '{"m":7,"m":8}', '{"n":null,"t":null}',
                '1', 'null', '[]', '"e', '{"m":', '{"e":null', '{"m":1')


def cases():
    for key, (child, _) in MODES.items():
        for mode in fixtures():
            action = '{"' + key + '":' + mode + '}'
            quorum = '{"Q":' + action + '}'
            yield key, child, key, mode
            yield key, ACTION, "action", action
            yield key, QUORUM, "quorum", quorum
            yield key, STATE, "state", '{"qst":' + quorum + ',"vts":[]}'
            yield key, STATE, "state", '[' + quorum + ',[]]'


def replay(image, oracle=None):
    cpu = Reader(image)
    trials = list(cases())
    if oracle:
        inputs = ''.join(f'{kind} {text}\n' for _, _, kind, text in trials)
        answers = subprocess.check_output([oracle], input=inputs, text=True).splitlines()
    else:
        answers = [row[3] for row in json.loads((HERE / "cases.json").read_text())]
    results = []
    for (key, start, kind, text), expected in zip(trials, answers, strict=True):
        actual, cursor = cpu.trial(key, start, text)
        require(actual == expected, f"{kind} {text!r} got {actual}, expected {expected}")
        results.append([key, hex(start), text, actual, cursor])
    print(len(results), "trials", Counter((r[0], "error" if r[3] == "error" else "ok") for r in results))
    return results


def controls(image):
    cpu = Reader(image)
    for key, (child, _) in MODES.items():
        action = '{"' + key + '":"e"}'
        cpu.memory.statics[0x7d9b20 + 4*(104 if key == "kkk" else 106)] = cpu.memory.read(
            0x7d9b20 + 4*(106 if key == "kkk" else 104), 4)
        try:
            cpu.trial(key, ACTION, action)
        except ValueError as exc:
            require(str(exc) == "mode route or depth", "wrong failure")
        else:
            raise ValueError("swapped action")
        del cpu.memory.statics[0x7d9b20 + 4*(104 if key == "kkk" else 106)]
        table = 0x7d6fd4 if key == "kkk" else 0x7d6e2c
        for slot, text in ((table, '"e"'), (table+20, '{"e":null}')):
            require(cpu.trial(key, child, text)[0].startswith("0 "), "initial mode")
            cpu.memory.statics[slot] = cpu.memory.read(slot+4, 4)
            require(cpu.trial(key, child, text)[0].startswith("1 "), "swapped mode")
            del cpu.memory.statics[slot]
    print("detected both swapped action arms and four e-to-n changes")


if __name__ == "__main__":
    check_manifest()
    print("node #115", uc.SHA256)
    image = C["V"]["R"]["E"].Image()
    results = replay(image, *sys.argv[1:])
    controls(image)
    require(results == json.loads((HERE / "cases.json").read_text()), "case transcript")
