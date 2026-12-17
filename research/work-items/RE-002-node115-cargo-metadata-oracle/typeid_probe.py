"""Find the crate build that gives a TypeId constant stored in node #115.

A TypeId covers the crate id (name + `-C metadata` + rustc version) and the shape of the type definition, but not
its field types. A short stub with the same item path, variants, fields and visibility therefore has the TypeId of
the real type, and one candidate costs one tiny rustc run. Needs rustc 1.95.0; the node is only read as data.
"""
import hashlib, os, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor


def probe(crate, source, item, candidates, wanted, edition="2021", jobs=8):
    """Return the first metadata value in `candidates` whose TypeId of `item` is in `wanted` (hex strings)."""
    text = ("\x23![no_std]\n\x23![allow(dead_code, improper_ctypes_definitions)]\n" + source +
            "\n\x23[no_mangle] pub extern \"C\" fn id() -> core::any::TypeId { core::any::TypeId::of::<" + item + ">() }\n")
    halves = [(w, bytes.fromhex(w)[:8], bytes.fromhex(w)[8:]) for w in wanted]
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "lib.rs")
        with open(path, "w") as out:
            out.write(text)

        def run(value):
            obj = os.path.join(tmp, value + ".o")
            done = subprocess.run(["rustc", "+1.95.0", "--crate-name", crate, "--crate-type", "lib", "--edition", edition,
                                   "-Cmetadata=" + value, "-Copt-level=1", "-Ccodegen-units=1", "--emit=obj", "-o", obj, path],
                                  capture_output=True, text=True)
            if done.returncode:
                raise RuntimeError(done.stderr[-1500:])
            with open(obj, "rb") as handle:
                data = handle.read()
            os.unlink(obj)
            return value, [w for w, low, high in halves if low in data and high in data]

        with ThreadPoolExecutor(jobs) as pool:
            for value, found in pool.map(run, dict.fromkeys(candidates)):
                if found:
                    return value, found[0]
    return None
