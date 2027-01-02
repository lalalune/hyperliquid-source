"""Join storage result branches on synthetic frames and authenticated ELF data."""
import base64
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

prior = Path(__file__).resolve().parent.parent / "string-cursor"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    cursor = runpy.run_path(str(prior / "replay.py"))
if not (log.getvalue() == (prior / "comparison.txt").read_text()):
    raise AssertionError()
display = cursor["prev"]["old"]
read, frames, sha, cs, crate = (display[k] for k in ("read", "frames", "sha", "cs", "crate"))
source = crate / "examples/storage_frame.rs"
print("prior replay PASS", sha(display["raw"]), "source", sha(source.read_bytes()))
ops = {}
for start, spans in {
    0x3151e90: [(0x3152383, 0x31523f6), (0x31524a6, 0x31524ab), (0x31525e5, 0x3152604)],
    0x431eef0: [(0x431ef59, 0x431ef65)],
    0x3046740: [(0x3046751, 0x3046765), (0x30467a3, 0x30467c0)],
    0x3d48180: [(0x3d481d1, 0x3d481e4), (0x3d48208, 0x3d48213), (0x3d48266, 0x3d482dd)],
}.items():
    frame = frames[start]
    body = read(start, frame["end"] - start)
    print("FDE", hex(frame["fde"]), hex(start), hex(frame["end"]), sha(body))
    ins = {i.address: i for i in cs.disasm(body, start)}
    for a, b in spans:
        while a < b:
            i = ins[a]
            ops[a] = i
            print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
            a += i.size
        if not (a == b):
            raise AssertionError()

if not (ops[0x30467bd].op_str == "byte ptr [rbx], 6"):
    raise AssertionError()
if not (ops[0x31525e5].op_str == "byte ptr [r15 + 8], 7"):
    raise AssertionError()
if not (ops[0x31523ea].op_str == "qword ptr [r15], 0"):
    raise AssertionError()
if not (ops[0x3d481de].op_str == "0x3d4829e"):
    raise AssertionError()
if not (ops[0x3d48280].mnemonic == "ja" and ops[0x3d48280].op_str == "0x3d482cd"):
    raise AssertionError()
i = ops[0x3d48282]
table = i.address + i.size + struct.unpack("<i", i.bytes[-4:])[0]
if not (table == 0x7bc9b4):
    raise AssertionError()
raw = read(table, 28)
def routes(data):
    return [table + n for n in struct.unpack("<7i", data)]

dest = [0x3d48292]*2 + [0x3d482cd]*3 + [0x3d482b6]*2
if not (routes(raw) == dest):
    raise AssertionError()
print(hex(table), raw.hex(), list(map(hex, dest)))
for j in range(len(raw)):
    changed = bytearray(raw)
    changed[j] ^= 1
    if not (routes(changed) != dest):
        raise AssertionError()
print("changed table bytes rejected", len(raw))

# Recover the expected text from the earlier target descriptors and the
# cursor corpus, then combine with Python's independent full-frame encoding.
cases = {}
for buf, row in cursor["cases"].items():
    _, value = row.split("|", 1)
    if value == "outside":
        cases[buf] = b"outside"
        continue
    if value.startswith("["):
        cases[buf] = b"1|" + value.encode()
        continue
    reason = {
        "MissingMarker": display["marker"] + display["short"],
        "Length": display["data"] + display["short"],
        "Payload": display["data"] + display["eof"],
    }.get(value, value.encode())
    cases[buf] = b"2|4|" + reason + b": " + base64.b64encode(buf)
for line in display["lines"]:
    buf = bytes.fromhex(line.split(b"|", 1)[0].decode())
    cases[buf] = display["expected"](buf)
for code in (196, 197, 198):
    buf = bytes([code, 32, 255])
    cases[buf] = display["expected"](buf)
for n in (31, 32, 33):
    for pos in range(n):
        payload = bytearray(range(128, 128+n))
        payload[:pos] = b"x"*pos
        buf = bytes([217, n]) + payload + bytes(range(256))
        reason = cursor["expected"](payload).encode()
        cases[buf] = b"1|" + reason if n == 32 else b"2|4|" + reason + b": " + base64.b64encode(buf)
fixture = "".join(x.hex()+"\n" for x in cases).encode()
print("fixture", len(cases), sha(fixture))
for tag in (b"1|", b"2|4|", b"outside"):
    print(tag, sum(v.startswith(tag) for v in cases.values()))
for flags in ([], ["--release"]):
    result = subprocess.check_output(["cargo", "+1.95.0", "run", "--offline", "--locked",
        "--quiet", "--manifest-path", crate/"Cargo.toml", "--example", source.stem, *flags], input=fixture)
    for (buf, expected), actual in zip(cases.items(), result.splitlines(), strict=True):
        if not (expected == actual):
            raise AssertionError((buf[:12], expected[:120], actual[:120]))
    print(flags, len(cases), sha(result))
for buf in (b"", b"\xda\xff", b"\xa2x", b"\xa1x", b"\xa1\xff", b"\xd9 "+b"\xff"*32):
    print(buf.hex(), cases[buf])

with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    for module in ("string_result.rs", "string_cursor.rs", "storage_result.rs"):
        (root/module).write_bytes((source.parent/module).read_bytes())
    for a, b in [("reason, input", "reason, cursor"), ("kind: 4", "kind: 3"),
                 ("pending == 2", "pending == 4"), ("1|{word", "2|{word")]:
        text = source.read_text()
        if not (text.count(a) == 1):
            raise AssertionError()
        (root/source.name).write_text(text.replace(a, b))
        exe = root/"mutant"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--extern",
            "node115_storage_value_decode=work/i3918/libstorage.rlib",
            root/source.name, "-o", exe], check=True)
        lines = subprocess.check_output([exe], input=fixture).splitlines()
        count = sum(x != y for x, y in zip(lines, cases.values(), strict=True))
        if not (count):
            raise AssertionError()
        print(a, b, "mismatches", count)
