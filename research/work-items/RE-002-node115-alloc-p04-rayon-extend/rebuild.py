#!/usr/bin/env python3
"""Rebuild three rayon 1.10.0 `Vec::par_extend` instantiations with ten codegen units and compare them with node #115.

Static only: the probe is compiled, never run, and the node is read as bytes.
  --build DIR   compile with cargo into DIR and take the functions from there instead of from bodies.bin
  --write       refresh records.json and bodies.bin (needs --build)
  --discover    with --build and --write: also search every free FDE for new equal functions

The scan, comparison and relocation checks are those of RE-001-node115-alt-l1map-ops (through its rows module),
pointed at this directory. This packet changes the symbol cleanup, the function families and the minimum size
(the par_extend bodies are 12 bytes).
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("l1map_ops_rebuild", HERE.parent/"RE-001-node115-alt-l1map-ops/rebuild.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)


def portable(symbol):
    """Drop crate disambiguators and ThinLTO suffixes, which change with the build directory."""
    return re.sub(r"\.llvm\.\d+", "", re.sub(r"Cs[0-9A-Za-z]+_(?=\d)", "", symbol))


def kind(symbol):
    for name in ("collect_with_consumer", "par_extend", "drop_in_place", "helper", "execute", "join_context", "run_inline", "drop"):
        if re.search(rf"(?<!\d){len(name)}{name}", symbol):
            return name
    raise ValueError(symbol)


ops.HERE = ops.rows.HERE = HERE
ops.portable = ops.rows.portable = portable
ops.rows.kind = kind
ops.rows.MINIMUM = 12


RAYON = "rayon-1.10.0/"
plain_constant, plain_check = ops.rows.constant, ops.rows.check_constant


def constant(obj, name):
    """As in the rows packet, but keep a rayon location relative to the crate root."""
    found = plain_constant(obj, name)
    if RAYON in found.get("path", ""):
        found["path"] = RAYON+found["path"].split(RAYON, 1)[1]
    return found


def check_constant(target, start, row, address):
    """A rayon location must name the same file, line and column of #115 vendored copy (z_vendor/rayon/)."""
    want = row["constant"]
    if not want.get("path", "").startswith(RAYON):
        return plain_check(target, start, row, address)
    size, line, column = ops.rows.struct.unpack("<QII", target.read(address+8, 16))
    path = target.read(target.relative[address], size).decode()
    tail = want["path"].removeprefix(RAYON)
    if not path.endswith("/z_vendor/rayon/"+tail) or (line, column) != (want["line"], want["column"]):
        raise ValueError((hex(start), row["offset"], path, line, column, want))
    return dict(destination=hex(address), location=f"z_vendor/rayon/{tail}:{line}:{column}")


ops.rows.constant, ops.rows.check_constant = constant, check_constant


plain_discover = ops.rows.discover


def discover(target, built):
    """As in the rows packet, then give each par_extend the instantiation whose jump goes to its own collect_with_consumer:
    the one whose built collect_with_consumer equals the #115 function at the jump destination.

    The three par_extend bodies are byte-equal outside the jump field, so the first equal name wins in the plain
    search; here the jump destination decides, so that one symbol never stands for two #115 functions.
    """
    found, rejected = plain_discover(target, built)
    for start, name in list(found.items()):
        if kind(name) != "par_extend":
            continue
        body = target.body(start)
        dest = start+len(body)+ops.rows.struct.unpack_from("<i", body, len(body)-4)[0]
        for other in sorted(built):
            if "10par_extend" not in other:
                continue
            goal = [portable(n.removeprefix(".text.")) for _, _, _, n in built[other][1]]
            if len(goal) != 1 or goal[0] not in built:
                continue
            try:
                ops.rows.compare(target, dest, *ops.rows.describe(built[goal[0]]))
            except (KeyError, ValueError):
                continue
            found[start] = other
    return found, rejected


ops.rows.discover = discover


if __name__ == "__main__":
    ops.rows.main()
