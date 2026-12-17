#!/usr/bin/env python3
"""RE-010 #3914: run the #115 fixed-width hex field visitor 0x26fa2a0 (+ 0x2eabce0) from the ELF bytes.

The vectors are compared with the independently authored `node115_nonce_key_decode::decode_key`
by src/node115-nonce-key-decode/tests/target_vectors.rs. The binary is never executed; the shared
offline interpreter tools/x86_115.py reads its bytes.

    python3 verify.py            re-derive vectors.tsv from the ELF, compare, run the patch controls
    python3 verify.py --write    rewrite vectors.tsv and verification.json
    python3 verify.py --rust     also run the Rust test and the corrupted-vector controls
"""
import hashlib
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY, HEX = 0x26FA2A0, 0x2EABCE0
SLOT = 0x64E0BD0                      # call *0x64e0bd0 at 0x26fa327, RELATIVE -> 0x2eabce0
INVALID_LENGTH, HEX_ERROR = 0x2CF1300, 0x2E31DA0
EXPECTED = 0x64366F0                  # third argument of the length error at 0x26fa35f
PANIC_SLOTS = (0x64DF870, 0x64DF520, 0x64DF620)
DESC, OUT, INPUT = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x200, x.HEAP_BASE + 0x400
ERROR_OBJECT = 0xE7707E7707E7707
WS = b"\t\n\r "
HEXDIGITS = b"0123456789abcdefABCDEF"
TEMPLATE = b"0123456789abcdefABCDEF0123456789abcdef01"
SEED = 3914

# (address, original byte, patched byte, description, expected). "equivalent": no reachable input differs,
# because the kind-0 caller only reaches 0x2eabce0 with exactly forty bytes (even length).
PATCHES = [
    (0x26FA2AE, 0x78, 0x58, "prefix compare 0x7830 ('0x') -> 0x5830 ('0X')", "detected"),
    (0x26FA2F3 + 2, 0x02, 0x00, "stripped prefix advances the pointer by 0", "detected"),
    (0x2EABCF8 + 2, 0x01, 0x00, "initial phase length & 1 -> length & 0", "equivalent"),
    (0x2EABD04, 0x01, 0x00, "whitespace mask without bit 32 (space)", "detected"),
    (0x2EABD3C + 3, 0xC9, 0xCA, "A..F value offset -0x37 -> -0x36", "detected"),
    (0x2EABD5A + 3, 0xA9, 0xAA, "a..f value offset -0x57 -> -0x56", "detected"),
    (0x2EABE89, 0x01, 0x09, "invalid-byte index adjustment 2*prefix -> prefix", "detected"),
]


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


class Visitor:
    def __init__(self, image, patches=None):
        self.machine = x.Machine(image, patches)
        mem = self.machine.memory
        mem.statics[SLOT] = HEX
        self.machine.real = frozenset([HEX])
        self.event = None

        def invalid_length(cpu):
            self.event = ("len", cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX])
            cpu.regs[x.RAX] = ERROR_OBJECT

        def hex_error(cpu):
            at = cpu.regs[x.RDI]
            self.event = ("byte", mem.read(at, 4), mem.read(at + 4, 4), mem.read(at + 8, 8))
            cpu.regs[x.RAX] = ERROR_OBJECT

        def panic(cpu):
            raise x.Panicked("panic slot")

        self.machine.calls[INVALID_LENGTH] = invalid_length
        self.machine.calls[HEX_ERROR] = hex_error
        for i, slot in enumerate(PANIC_SLOTS):
            fake = 0x7700000000 + 0x100 * i
            mem.statics[slot] = fake
            self.machine.slots[fake] = panic

    def run(self, data):
        mem = self.machine.memory
        mem.write(DESC, 8, 0)
        mem.write(DESC + 8, 8, OUT)
        mem.write(DESC + 16, 8, 20)
        mem.put_bytes(OUT, bytes(20))
        if data:
            mem.put_bytes(INPUT, data)
        self.event = None
        rax = self.machine.run(ENTRY, {x.RDI: DESC, x.RSI: INPUT, x.RDX: len(data)})
        rdx = self.machine.regs[x.RDX]
        if rax == 0:
            require(self.event is None, "success without error call")
            return "ok:%s:%d" % (mem.bytes_at(OUT, 20).hex(), rdx)
        require(rax == 1 and rdx == ERROR_OBJECT, "error return pair")
        kind = self.event[0]
        if kind == "len":
            require(self.event[2] == DESC and self.event[3] == EXPECTED, "length error arguments")
            return "len:%d" % self.event[1]
        require(self.event[1] == 1, "hex error tag 1")
        return "byte:%02x:%d" % (self.event[2], self.event[3])


def cases():
    """(input spec, bytes). Specs: hex:<input> or tpl:<prefix>:<position>:<byte> on TEMPLATE."""
    for prefix in (0, 1):
        for pos in (0, 1, 38, 39):
            for value in range(256):
                data = bytearray(TEMPLATE)
                data[pos] = value
                yield "tpl:%d:%d:%02x" % (prefix, pos, value), b"0x" * prefix + bytes(data)
    explicit = [b"", b"0", b"0x", b"0X", b"x0" + TEMPLATE[2:], b"0x0x" + TEMPLATE[2:], b"00x" + TEMPLATE[3:],
                b"0X" + TEMPLATE, b" " * 40, b"0x" + b" " * 40, b"1" + b" " * 39, b"123" + b" " * 37,
                b"1 2" + b"3" * 37, b"\t" * 39 + b"f", b"f" + b"\r" * 38 + b"e", TEMPLATE.upper(), b"0x" + TEMPLATE.upper()]
    for length in range(0, 46):
        explicit.append(TEMPLATE[:length] if length <= 40 else TEMPLATE + b"a" * (length - 40))
        explicit.append(b"0x" + (TEMPLATE[:length] if length <= 40 else TEMPLATE + b"b" * (length - 40)))
    for data in explicit:
        yield "hex:" + data.hex(), data
    rnd = random.Random(SEED)
    near = [0x00, 0x08, 0x0B, 0x0C, 0x1F, 0x21, 0x2F, 0x3A, 0x40, 0x47, 0x60, 0x67, 0x7F, 0x80, 0xFF]
    for n in range(900):
        roll = n % 3
        body = bytearray()
        while len(body) < 40:
            r = rnd.random()
            if r < (0.75 if roll else 0.5):
                body.append(rnd.choice(HEXDIGITS))
            elif r < 0.97:
                body.append(rnd.choice(WS))
            else:
                body.append(rnd.choice(near))
        prefix = b"0x" if rnd.random() < 0.5 else b""
        data = prefix + bytes(body)
        if roll == 2 and rnd.random() < 0.3:
            data = data[:-1] if rnd.random() < 0.5 else data + b" "
        yield "hex:" + data.hex(), data


def rows(visitor):
    yield "input\tresult"
    for spec, data in cases():
        yield "%s\t%s" % (spec, visitor.run(data))


def summarize(text):
    kinds = {}
    for row in text.splitlines()[1:]:
        kind = row.split("\t")[1].split(":")[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    return kinds


def control(image, patch, committed):
    va, before, after, what, expected = patch
    require(image.blob[image.offset(va)] == before, "patch site %#x (%s)" % (va, what))
    try:
        text = "\n".join(rows(Visitor(image, {va: after}))) + "\n"
    except (x.Halt, x.Panicked, x.EvidenceError) as err:
        return dict(va="%#x" % va, what=what, outcome="halt: %s" % err, detected=True, expected=expected)
    changed = sum(a != b for a, b in zip(text.splitlines(), committed.splitlines()))
    return dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what, rows_changed=changed,
                detected=changed > 0, expected=expected)


def rust(env_dir=None):
    env = dict(os.environ)
    if env_dir:
        env["NONCE_KEY_TARGET_VECTORS"] = str(env_dir)
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work" / "target" / "nonce-key-decode"))
    cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path",
           str(ROOT / "src/node115-nonce-key-decode/Cargo.toml"), "--test", "target_vectors"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True).returncode


CORRUPTIONS = [("ok:", "success output byte"), ("len:", "length error count"), ("byte:", "invalid byte index")]


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    require(image.exact_fde(ENTRY) == (0x26FA2A0, 0x26FA3A8) and image.exact_fde(HEX) == (0x2EABCE0, 0x2EABED0),
            "FDE extents")
    require(image.relative()[SLOT] == HEX, "slot 0x64e0bd0 -> 0x2eabce0")
    text = "\n".join(rows(Visitor(image))) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(text)
    require((HERE / "vectors.tsv").read_text() == text, "vectors.tsv differs from the re-derived vectors")
    result = dict(target=TARGET, rows=len(text.splitlines()) - 1, kinds=summarize(text),
                  patch_controls=[control(image, p, text) for p in PATCHES])
    for c in result["patch_controls"]:
        require(c["detected"] == (c["expected"] == "detected"), "patch control outcome: " + c["what"])
    if "--rust" in sys.argv:
        require(rust() == 0, "Rust vector test fails on the committed vectors")
        controls = []
        for marker, what in CORRUPTIONS:
            tmp = pathlib.Path(tempfile.mkdtemp(prefix="key-vectors-", dir=ROOT / "work"))
            lines = text.splitlines()
            index = next(i for i, line in enumerate(lines) if i and line.split("\t")[1].startswith(marker))
            spec, res = lines[index].split("\t")
            fields = res.split(":")
            if marker == "ok:":  # first output nibble
                fields[1] = "%x" % (int(fields[1][0], 16) ^ 1) + fields[1][1:]
            else:  # length, or invalid-byte index
                fields[-1] = str(int(fields[-1]) + 1)
            lines[index] = spec + "\t" + ":".join(fields)
            (tmp / "vectors.tsv").write_text("\n".join(lines) + "\n")
            code = rust(tmp)
            shutil.rmtree(tmp)
            controls.append(dict(line=index, what=what, rust_test_exit=code))
            require(code != 0, "corrupted line %d (%s) accepted by the Rust test" % (index, what))
        result["rust_corruption_controls"] = controls
    out = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "verification.json").write_text(out)
    else:
        kept = json.loads((HERE / "verification.json").read_text())
        for key, value in result.items():
            require(kept.get(key) == value, "verification.json field %s differs" % key)
    print(out, end="")


if __name__ == "__main__":
    main()
