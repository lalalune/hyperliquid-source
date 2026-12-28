# SPDX-License-Identifier: MIT
"""Offline #115 checks of ownership on exceptional freeze writer exits."""
import argparse
import json
from pathlib import Path
import runpy
from struct import unpack
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset(frozenset())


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
LAYOUT = HERE.parent / "RE-012-i3927-freeze-writer-layout"
L = runpy.run_path(str(LAYOUT / "verify.py"))
C, x, VA, require = (L[k] for k in ("C", "x", "VA", "require"))
uc, words = C["uc"], L["words"]
PRIOR = json.loads((LAYOUT / "writer.json").read_bytes())
STACK, LOCK = x.STACK_TOP - 0x1000, x.HEAP_BASE
ITEMS, EXCEPTION = LOCK + 0x3000, LOCK + 0x8000
HEADER = words(7, LOCK + 0x9000, 3)
# Function addresses, after following the GOT for indirect calls.
ROLES = {
    0x56186c0: "apply", 0x5b1d0f0: "act", 0x5b232a0: "reply", 0x635de30: "free",
    0x4f33990: "history", 0x5b20c00: "item", 0x4f35280: "saved", 0x4f2fd70: "replies",
    0x5bb35f0: "slow", 0x63f0a50: "resume", 0x1680cab: "abort", 0x1680e60: "assert",
    0x5c87d50: "once",
}


def build(folder):
    prior = L["rebuild"](folder)
    stable = C["stable_names"]
    require(stable({"writer": prior}) == stable({"writer": PRIOR}), "layout build")
    harness = folder / "harness"
    subprocess.run(["patch", "-p1", "--fuzz=0", "-i", HERE / "ownership.patch"],
                   cwd=harness, check=True)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--target-dir", folder / "target", "-j4", "--", "-Csave-temps",
                    "-Csymbol-mangling-version=v0", "-Clinker=true"], cwd=harness, check=True)
    records = C["extract"](folder)
    writer = records.pop("writer")
    saved = json.loads((L["CLEANUP"] / "compiler.json").read_bytes())
    del saved["writer"]
    require(stable(records) == stable(saved), "cleanup helpers changed")
    return writer


def calls(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = {}
    end = 0
    for ins in md.disasm(body, 0):
        end += ins.size
        if ins.mnemonic == "call":
            kind = {b"\xe8": 4, b"\xff\x15": 9}[bytes(ins.bytes[:-4])]
            result[ins.address] = (end - 4, kind, unpack("<i", ins.bytes[-4:])[0])
    require(end == len(body), "incomplete decode")
    return result


def sites(frame, decoded):
    data = bytes.fromhex(frame["lsda"])
    table = uc.parse_lsda(data, 0, len(data), lambda *_: None)
    require(table["filters"] == {1: (-1,)} and table["raw"] == data, "LSDA filters")
    result = {}
    end = 0
    for start, length, pad, action in table["sites"]:
        require(end <= start and start + length <= frame["range"] and pad < frame["range"], "site")
        end = start + length
        for pc, (offset, _, _) in decoded.items():
            if start <= pc < end:
                require(offset + 4 <= end, "partial call")
                result[pc] = (pad, action)
    return result


def programs(image, writer):
    def shape(edge):
        return None if edge is None else (bool(edge[0]), edge[1])

    node = image.body(VA, 2248)
    target = C["W"]["unwind"](image.frame(VA))
    require(target["range"] == len(node), "FDE")
    decoded = calls(node)
    edges = sites(target, decoded)
    roles = {}
    for pc, (off, kind, disp) in decoded.items():
        address = VA + off + 4 + disp
        if kind == 9:
            address = int(image.slots[address], 16)
        roles[pc] = ROLES.get(address, hex(address))
    helpers = json.loads((L["CLEANUP"] / "compiler.json").read_bytes())
    helpers["writer"] = PRIOR
    C["compare"](image, helpers)
    yield node, edges, roles
    for obj in (writer, PRIOR):
        body = bytes.fromhex(obj["body"])
        u = obj["unwind"]
        require(len(body) == u["range"] and all(u[k] == target[k] for k in
                ("cie", "personality", "types")), "writer frame")
        refs = calls(body)
        fields = {f["offset"]: f for f in obj["fields"]}
        require(len(fields) == 70 and len(refs) == len(decoded) == 46, "reference count")
        clean = C["stable_names"]({"writer": obj})["writer"]["fields"]
        previous = C["stable_names"]({"writer": PRIOR})["writer"]["fields"]
        require([dict(f, offset=g["offset"]) for f, g in zip(clean, previous, strict=True)] ==
                previous, "changed binding")
        local = sites(u, refs)
        names = {}
        for pc, q in zip(decoded, refs, strict=True):
            off, kind, disp = refs[q]
            require(kind == decoded[pc][1] == fields[off]["kind"] and disp == 0 and
                    fields[off]["addend"] == -4, "call relocation")
            names[q] = roles[pc]
            require(shape(edges.get(pc)) == shape(local.get(q)), "call protection")
        yield body, local, names


class Replay(x.Machine):
    """Start at apply. Treat callees as opaque and enter pads through LSDA."""
    def __init__(self, image, code, sites, names, old=False):
        super().__init__(image)
        self.code, self.sites, self.names = code, sites, names
        self.unlock = STACK + (8 if old else 16)
        self.header = STACK + (16 if old else 32)

    def read_code(self, pc, size):
        return self.code[pc:pc + size]

    def pad(self, pc, second):
        landing, action = self.sites[pc]
        require(landing and action == int(second), "exception action")
        self.regs[x.RAX], self.regs[x.RDX] = EXCEPTION, 0 if not second else x.MASK[8]
        return landing

    def run_case(self, failure, count, index, slow, again=None):
        def find(name):
            return next(pc for pc, label in self.names.items() if label == name)

        self.regs = [x.POISON] * 16
        self.regs[x.RSP], self.regs[x.R14] = STACK, LOCK
        mem = self.memory
        mem.reset()
        mem.write(self.unlock, 8, LOCK + 0x6a8)
        mem.write(LOCK + 0x6a8, 8, 9 if slow else 8)
        mem.put_bytes(STACK + 0xb0, words(count + 2, ITEMS, count) + HEADER)
        pc = find("apply")
        occurrences, unwinding, trace = 0, False, []
        for _ in range(256):
            require(0 <= pc < len(self.code), "escaped writer")
            if pc not in self.names:
                locked = self.code[pc] == 0xf0
                row = x.decode(self.read_code, pc + int(locked))
                require(locked == (row.op == "cmpxchg"), "atomic prefix")
                if row.op == "cmpxchg":
                    require(self.address(row.a) == LOCK + 0x6a8 and row.width == 8 and
                            self.regs[x.RAX] == 8 and self.get(row.b, 8) == 0, "unlock")
                    trace.append("unlock")
                pc = self.step(row)
                if locked:
                    require(mem.read(LOCK + 0x6a8, 8) == (9 if slow else 0), "unlock state")
                continue
            name = self.names[pc]
            ptr, size, flags = (self.regs[r] for r in (x.RDI, x.RSI, x.RDX))
            if name in ("act", "reply", "item"):
                entry, off = divmod(ptr - ITEMS, 360)
                require(0 <= entry < count and off == (240 if name == "reply" else 0), "item address")
                name += str(entry)
            elif name == "free":
                require((ptr, size, flags) == (ITEMS, 360*(count+2), 0), "items allocation")
            elif name in ("history", "saved"):
                require(ptr == STACK + (0xe0 if name == "history" else 0x128), "apply field")
            elif name == "replies":
                require(ptr == self.header and mem.bytes_at(ptr, 24) == HEADER, "reply ownership")
            elif name == "slow":
                require((ptr, size) == (LOCK + 0x6a8, 0), "unlock slow")
            elif name == "resume":
                require(ptr == EXCEPTION, "resume pointer")
            trace.append(name)
            if name in ("resume", "abort"):
                return trace
            for reg in (*x.VOLATILE, x.RAX, x.RDX):
                self.regs[reg] = x.POISON
            if not unwinding and self.names[pc] == failure:
                if occurrences == index:
                    pc, unwinding = self.pad(pc, False), True
                    continue
                occurrences += 1
            if unwinding and len(trace) == again:
                pc = self.pad(pc, True)
                continue
            if name == "history" and failure in ("once", "assert") and not unwinding:
                # Enter the post-drop failure at its call. Exclude the
                # status decision and LazyLock internals from this slice.
                pc = find(failure)
            else:
                pc += 5 if self.code[pc] == 0xe8 else 6
        raise ValueError("cleanup loop bound")


def expected(failure, count, index, slow):
    events = ["apply"]
    if failure != "apply":
        for i in range(count):
            if failure in ("act", "reply") and i > index:
                events.append("item" + str(i))
            else:
                events.extend(["act" + str(i), "reply" + str(i)])
        events.extend(["free", "history"])
        events.append(failure if failure in ("once", "assert") else "saved")
        events.append("replies")
    return events + ["unlock"] + (["slow"] if slow else []) + ["resume"]


def compare(node, rust, prior):
    cases = []
    for count in (0, 1, 2, 4):
        for failure in ("apply", "act", "reply", "history", "once", "assert"):
            for index in range(count if failure in ("act", "reply") else 1):
                for slow in (False, True):
                    args = failure, count, index, slow
                    trace = expected(*args)
                    require(node.run_case(*args) == trace, "node cleanup")
                    require(rust.run_case(*args) == trace, "Rust cleanup")
                    old = trace.copy()
                    if failure in ("act", "reply", "history"):
                        old.remove("replies")
                    require(prior.run_case(*args) == old, "negative control")
                    failed = failure + str(index) if failure in ("act", "reply") else failure
                    second = []
                    for n in range(trace.index(failed) + 1, len(trace)):
                        if trace[n] in ("free", "unlock", "resume"):
                            continue
                        abort = trace[:n+1] + ["abort"]
                        require(node.run_case(*args, n+1) == abort, "node second failure")
                        require(rust.run_case(*args, n+1) == abort, "Rust second failure")
                        second.append(trace[n])
                    cases.append([*args, trace, old, second])
    return cases


def measure(writer):
    image = x.load_image()
    node, rust, prior = [Replay(image, *p, old=i == 2)
                         for i, p in enumerate(programs(uc.load_target(), writer))]
    require(len(rust.code) == 2255 and len(prior.code) == 2250, "writer size")
    result = L["Result"](image, rust.code, L["RUST"])
    cases = (LAYOUT / "cases.jsonl").read_bytes().splitlines()
    require(len(cases) == 168, "schedule count")
    for row in cases:
        first, second, fill, output, _ = json.loads(row)
        actual = result.project(first, second, fill, HEADER)
        require(actual == (None if output is None else HEADER + bytes.fromhex(output)[24:]),
                "return projection")
    return compare(node, rust, prior)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = HERE / "writer.json"
    if args.rebuild or args.write:
        work = HERE.parents[2] / "work"
        work.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as folder:
            candidate = build(Path(folder))
        if args.write:
            path.write_text(json.dumps(candidate, indent=2, sort_keys=True) + "\n")
        stable = C["stable_names"]
        require(stable({"writer": candidate}) == stable({"writer": json.loads(path.read_bytes())}),
                "writer replay")
    cases = measure(json.loads(path.read_bytes()))
    raw = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in cases)
    if args.write:
        (HERE / "cases.jsonl").write_text(raw)
    require((HERE / "cases.jsonl").read_text() == raw, "case replay")
    print("#115 Linux x86-64", x.SHA256)
    print("46 calls, 168 return projections,", len(cases), "first failures,",
          sum(len(r[-1]) for r in cases), "second failures")
    print("Prior missed replies in", sum(r[-3] != r[-2] for r in cases), "cases")
    print("Rust writer 2255 bytes vs 2248, no byte or unwind credit")


if __name__ == "__main__":
    main()
