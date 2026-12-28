# SPDX-License-Identifier: MIT
"""Compare the #115 freeze result at the replay worker boundary, offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import pack, unpack_from
import subprocess
import tempfile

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

CLEANUP = HERE.parent / "RE-012-i3927-freeze-cleanups"
C = runpy.run_path(str(CLEANUP / "verify.py"))
R = runpy.run_path(str(HERE.parent / "RE-012-node115-gossip-replay-worker/replay.py"))
x, words, require = R["x"], R["words"], C["require"]
VA = C["WRITER"]
CELL = 0x64F01D8
MAX = (1 << 64) - 1
# FDE-relative half-open ranges: save replies, assemble, time, untuple, return.
NODE = ((0x20a, 0x226), (0x2dd, 0x3da), (0x490, 0x4db), (0x515, 0x562), (0x5f0, 0x62a))
RUST = ((0x21c, 0x238), (0x2e8, 0x3e1), (0x4a3, 0x4eb), (0x525, 0x56f), (0x5f7, 0x62e))


def rebuild(folder):
    subprocess.run(["bash", CLEANUP / "build.sh", folder], check=True)
    before = C["extract"](folder)
    original = json.loads((CLEANUP / "compiler.json").read_bytes())
    require(C["stable_names"](before) == C["stable_names"](original), "baseline build")
    harness = folder / "harness"
    subprocess.run(["patch", "-p1", "--fuzz=0", "-i", HERE / "outcome.patch"], cwd=harness, check=True)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--target-dir", folder / "target", "-j4", "--", "-Csave-temps",
                    "-Csymbol-mangling-version=v0", "-Clinker=true"], cwd=harness, check=True)
    after = C["extract"](folder)
    old, new = C["stable_names"](before), C["stable_names"](after)
    require([k for k in old if new[k] != old[k]] == ["writer"], "cleanup change")
    result, placed = C["compare"](C["uc"].load_target(), after)
    require(result == json.loads((CLEANUP / "records.json").read_bytes())
            and placed == (CLEANUP / "placed.bin").read_bytes(), "cleanup replay")
    print("Both builds reproduced 13 cleanup bodies, 2276 placed bytes and unwind records")
    return after["writer"]


class Result(x.Machine):
    """Interpret selected instructions. Keep code bytes separate from synthetic state."""

    def __init__(self, image, code, spans):
        super().__init__(image)
        self.code, self.spans = code, spans
        self.reload, self.failure = (0x30c, 0x741) if spans == NODE else (0x317, 0x745)
        # Model's PC32 REPORT+24 reference is unplaced. Supply the ready
        # value at its decoded effective address, leaving code unchanged.
        self.memory.statics[CELL if spans == NODE else VA + 0x309] = 0

    def read_code(self, va, count):
        return self.code[va - VA:va - VA + count]

    def project(self, first, second, fill, header=words(0, 8, 0)):
        stack, lock = x.STACK_TOP - 0x1000, x.HEAP_BASE
        out, initial, later = lock + 0x1000, lock + 0x2000, lock + 0x6000
        m = self.memory
        m.reset()
        m.put_bytes(stack, bytes([fill]) * 0x200)
        m.put_bytes(out, bytes([fill ^ 0xff]) * 80)
        self.regs = [x.POISON] * 16
        self.xmm = [x.POISON | x.POISON << 64] * 16
        self.regs[x.RSP], self.regs[x.R14] = stack, lock
        m.write(stack + 0xa8, 8, out)
        m.put_bytes(stack + 0xc8, header)
        m.write(lock + 0xb00, 8, initial)
        for ptr, (height, scheduled), tag in ((initial, first, 1), (later, second, 2)):
            m.write(ptr + 0x18, 8, 100 + tag)
            m.write(ptr + 0x28, 8, height)
            m.put_bytes(ptr + 0x60, pack("<III", 2024*8192+tag, 600+tag, 123+tag))
            m.put_bytes(ptr + 0x1c58, words(int(scheduled is not None), scheduled or 0))
            m.write(ptr + 0x39d8, 8, 200 + tag)
        reloaded = False
        for stage, (start, stop) in enumerate(self.spans):
            if stage == 3:
                # The untimed slot is reused. A missing copy back could
                # otherwise read its own earlier, still identical value.
                slot = 0x50 if self.spans == NODE else 0x40
                m.put_bytes(stack + slot, bytes([fill ^ 0xff]) * 80)
            pc = VA + start
            while pc != VA + stop:
                require(VA + start <= pc < VA + stop, "unexpected projection edge")
                if pc == VA + self.reload:
                    # Deliberately distinguish the second load from the first.
                    m.write(lock + 0xb00, 8, later)
                    reloaded = True
                row = x.decode(self.read_code, pc)
                pc = self.step(row)
                if pc == VA + self.failure:
                    require(reloaded and row.op == "jcc", "assertion branch")
                    return None
                require(pc >= row.next, "back edge in projection")
        require(reloaded == (first[1] is not None), "record reload")
        return m.bytes_at(out, 80)


class Consumer(R["Worker"]):
    def apply(self, m):
        self.mark("A")
        self.put_data(m.regs[x.RDI], self.result)

    def timing(self, m):
        require(self.data(m.regs[x.RSI], 40) == self.result[40:] and m.regs[x.RDX] == 1, "timing")
        super().timing(m)

    def consume(self, data, height, pause):
        self.result = data
        row, = self.case(19, [[0, 19, 19, [1, 0, 1]]], height, head=0)
        require(row["trace"].endswith("RTSK" + ("W" if pause else "")), "pause decision")
        require(row["archive"] == (1 if height % 11 == 0 else 2), "archive decision")
        return row["trace"]


def expected(first, second, fill):
    height, freeze = first
    current, schedule = second if freeze is not None else first
    tag = 2 if freeze is not None else 1
    if schedule is not None and schedule < current:
        return None
    pad = bytes([fill])
    return (words(0, 8, 0, height) + bytes([height == freeze]) + pad*7
            + words(100+tag, current, 200+tag) + pack("<III", 2024*8192+tag, 600+tag, 123+tag)
            + bytes([current == schedule]) + pad*3)


def measure(image, writer):
    require(image.exact_fde(VA) == (VA, VA+2248), "writer FDE")
    node = x.Machine(image).read_code(VA, 2248)
    require(VA + 0x2fe + unpack_from("<i", node, 0x2fa)[0] == CELL, "report cell")
    code = bytes.fromhex(writer["body"])
    previous = json.loads((CLEANUP / "compiler.json").read_bytes())["writer"]
    old = bytes.fromhex(previous["body"])
    require(len(code) == len(old) == 2250, "writer extent")
    marker, = [r for r in writer["fields"] if r["offset"] == 0x305]
    require(marker["symbol"].endswith("4lock6REPORT") and marker["addend"] == 20
            and marker["kind"] == 2 and code[0x305:0x309] == bytes(4), "report relocation")
    actual, model, baseline = Result(image, node, NODE), Result(image, code, RUST), Result(image, old, RUST)
    worker = Consumer(image)
    cases = []
    for height in (0, 10, 11, MAX):
        for freeze in dict.fromkeys((None, 0, height, MAX)):
            first = (height, freeze)
            for second in ((11, None), (11, 10), (11, 11), (11, 12), (MAX, MAX), (0, 0)):
                for fill in (0x5a, 0xa5):
                    data = actual.project(first, second, fill)
                    require(data == expected(first, second, fill), "node projection")
                    require(model.project(first, second, fill) == data, "Rust projection")
                    prior = baseline.project(first, second, fill)
                    trace = None
                    if data is None:
                        require(prior is None, "old assertion")
                    else:
                        require(prior != data and prior == data[:24] + data[32:40] + data[24:32] + data[40:],
                                "old swapped pair")
                        trace = worker.consume(data, height, freeze == height)
                    cases.append([first, second, fill, None if data is None else data.hex(), trace])
    require(C["stable_names"]({"writer": dict(writer, body=previous["body"])}) ==
            C["stable_names"]({"writer": previous}), "writer metadata")
    require([i for i, (a, b) in enumerate(zip(code, old)) if a != b] == list(range(0x3c1, 0x3c8)),
            "writer delta")
    return cases


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw = HERE / "writer.json"
    if args.rebuild or args.write:
        (HERE.parents[2] / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=HERE.parents[2] / "work") as folder:
            writer = rebuild(Path(folder))
        if args.write:
            raw.write_text(json.dumps(writer, indent=2, sort_keys=True) + "\n")
        require(C["stable_names"]({"writer": writer}) ==
                C["stable_names"]({"writer": json.loads(raw.read_bytes())}), "writer replay")
    cases = measure(x.load_image(), json.loads(raw.read_bytes()))
    log = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in cases)
    if args.write:
        (HERE / "cases.jsonl").write_text(log)
    require((HERE / "cases.jsonl").read_text() == log, "case replay")
    valid = [row for row in cases if row[3] is not None]
    print("#115 Linux x86-64", x.SHA256)
    print(len(valid), "returns and worker traces,", len(cases)-len(valid), "assertion edges")
    print(sum(row[4].endswith("W") for row in valid), "waits")
    print("Writer 2250 vs 2248, range, CFA and LSDA remain different")


if __name__ == "__main__":
    main()
