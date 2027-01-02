"""sources.py withdrawal DIR   the two-field writer probe, derived from RE-008-i3928-stake-writers-115 as RE-011-i3917-withdrawal-un does it
sources.py records DIR      a copy of the RE-002-node115-json-state-records harness whose lock names the cached cc and libc

The copied Cargo.toml gets absolute paths. cc serves only the C build that build.sh skips, and libc gives the allocator wrapper its integer types."""
import glob
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "tools/elf_index.py").is_file())
ITEMS, out = ROOT / "research/work-items", Path(sys.argv[2])
CACHED = {"cc": "1.14.0", "libc": "0.2.191"}


def withdrawal():
    base = ITEMS / "RE-008-i3928-stake-writers-115"
    out.mkdir(parents=True)
    shutil.copyfile(base / "Cargo.toml", out / "Cargo.toml")
    shutil.copyfile(ITEMS / "RE-011-i3917-withdrawal-un/Cargo.lock", out / "Cargo.lock")
    src = (base / "probe.rs").read_text().split("use std::collections")[0]
    for old, new in (("Time", "Address"), ("[u32; 3]", "[u8; 20]"), ("UserDelegation", "UserNumber"), ('"t"', '"u"'), ('"w"', '"n"'),
                     ("timed", "write_row"), ("time", "address"), ("wei", "number")):
        src = src.replace(old, new)
    (out / "probe.rs").write_text(src)


def records():
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(ITEMS / "RE-002-node115-json-state-records/harness", out)
    toml = (out / "Cargo.toml").read_text()
    (out / "Cargo.toml").write_text(toml.replace("../../../../src", str(ROOT / "src")))
    lock = (out / "Cargo.lock").read_text()
    home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
    for name, have in CACHED.items():
        crates = sorted(glob.glob("%s/registry/cache/*/%s-%s.crate" % (home, name, have)))
        if not crates:
            continue        # the locked version is expected in the cache instead
        digest = hashlib.sha256(Path(crates[0]).read_bytes()).hexdigest()
        lock = re.sub(r'name = "%s"\nversion = "[^"]+"\nsource = ([^\n]+)\nchecksum = "[0-9a-f]+"' % name,
                      lambda m: 'name = "%s"\nversion = "%s"\nsource = %s\nchecksum = "%s"' % (name, have, m[1], digest), lock)
    (out / "Cargo.lock").write_text(lock)


{"withdrawal": withdrawal, "records": records}[sys.argv[1]]()
