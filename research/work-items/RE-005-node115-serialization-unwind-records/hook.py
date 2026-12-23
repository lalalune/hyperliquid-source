"""Run a packet's rebuild.py and save every relocatable ELF object it reads with Path.read_bytes
(also the ELF members of an ar archive such as an .rlib).

  hook.py DUMP_DIR path/to/rebuild.py [args...]

The packet script runs unchanged; its own pass/fail result is not used here (unwind.py re-identifies each
codec by comparing compiled bodies with node #115 outside relocation fields).
"""
import hashlib
import pathlib
import runpy
import sys

dump = pathlib.Path(sys.argv[1])
dump.mkdir(parents=True, exist_ok=True)
orig = pathlib.Path.read_bytes


def save(b):
    if b[:4] == b"\x7fELF" and len(b) > 18 and b[16] == 1:
        (dump / (hashlib.sha256(b).hexdigest()[:16] + ".o")).write_bytes(b)


def members(b):
    pos = 8
    while pos + 60 <= len(b):
        size = int(b[pos + 48:pos + 58].decode().strip() or 0)
        yield b[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)


def read_bytes(self):
    b = orig(self)
    save(b)
    if b[:8] == b"!<arch>\n":
        for m in members(b):
            save(m)
    return b


pathlib.Path.read_bytes = read_bytes
sys.argv = sys.argv[2:]
sys.path.insert(0, str(pathlib.Path(sys.argv[0]).resolve().parent))
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit:
    pass
