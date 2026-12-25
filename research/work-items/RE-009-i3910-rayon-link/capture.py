"""Read complete STT_FUNC sections and their RELA, CIE/FDE and LSDA from fresh objects only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import require
from unwind_compare_115 import Object

LANES = ("slot", "account", "contract")
UNITS = {"extend": 12, "bridge": 24, "consume": 16}
NAMES = dict(extend="10par_extend17h", bridge="bridge_producer_consumer6helper17h", consume="12consume_iter17h",
             list_complete="ListVecFolder", list_drop="LinkedList", reserve="do_reserve_and_handle",
             worker="8registry9in_worker", encoder="6encode17h", expand="11expand_into17h", grow="8grow_one17h",
             tls="FnOnce9call_once", registry="15global_registry", memcpy="memcpy", free="sdallocx",
             overflow="panic_const_add_overflow", panic="panic_fmt", cleanup="panic_in_cleanup", resume="_Unwind_Resume")


def sha(b):
    return sha256(b).hexdigest()


def only(values):
    value, = values
    return value


def stable(symbol):
    return re.sub(r"\.llvm\.\d+$", "", symbol)


def read_data(objects, obj, idx):
    n, _, s, off, _ = obj.syms[idx]
    if s == 0:
        name = obj.text(n)
        obj, s, off = only((o, sec, at) for o in objects for label, kind, sec, at, _ in o.syms
                           if sec and kind == 1 and o.text(label) == name)
    raw = obj.section(s)
    require(off == 0, "standalone data")
    if raw == b"mid > len":
        require(not obj.relocations(s), "split message")
        return "message", dict(raw=raw.hex())
    require(len(raw) == 24 and not any(raw[:8]), "Location")
    (pos, (kind, ptr, add)), = obj.relocations(s).items()
    require((pos, kind, add) == (0, 1, 0), "Location pointer")
    _, _, ref, start, _ = obj.syms[ptr]
    length, line, col = struct.unpack_from("<QII", raw, 8)
    path = obj.section(ref)[start:start + length].decode()
    role = {(204, 1): "accum", (843, 40): "slice"}[line, col]
    require(path.endswith({"accum": "core/src/iter/traits/accum.rs",
                           "slice": "z_vendor/rayon/src/slice/mod.rs"}[role]), "source path")
    return role, dict(raw=raw.hex(), path=path, pointer_kind=kind)


def extract(build, unit, prefix="libbatch.batch."):
    files = sorted((build / unit).glob(prefix + "*.rcgu.o"))
    require(files, "missing batch objects " + unit)
    objects = [Object(p.read_bytes()) for p in files]
    functions = {name: (obj, sec, offset, size) for obj in objects
                 for names, sec, offset, size in obj.functions() for name in names}
    return objects, functions


def function(objects, functions, key, main=False):
    symbol = only(n for n in functions if NAMES[key] in n and
                  (key != "list_drop" or "4drop17h" in n) and
                  (key != "list_complete" or "8complete17h" in n))
    obj, sec, offset, size = functions[symbol]
    body = obj.section(sec)
    require(offset == 0 and size == len(body) and symbol in obj.section_name(sec), "complete STT_FUNC")
    fields = []
    for off, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        require(0 <= off <= size - 4 and body[off:off+4] == bytes(4), "zero field")
        name = stable(obj.symbol(idx))
        r = dict(offset=off, width=4, kind=kind, addend=add)
        if main:
            require(kind in (2, 4, 9) and add == -4, "x86_64 RELA")
            if kind == 2:
                r["role"], r["data"] = read_data(objects, obj, idx)
                # Internal anonymous labels include path-dependent ThinLTO module hashes.
                name = obj.section_name(obj.syms[idx][2]).split(".Lanon.")[0] or "anon"
            else:
                r["role"] = only(k for k, text in NAMES.items() if text in name)
            r["symbol"] = name
        fields.append(r)
    entry = dict(symbol=stable(symbol), raw=body.hex(), sha256=sha(body), fields=fields)
    if main:
        frame = obj.frame(sec, 0)
        lsda, = [obj.section(i) for i in range(len(obj.sh)) if
                 obj.section_name(i) == ".gcc_except_table." + symbol]
        require(frame["range"] == size and frame["personality"] == "rust_eh_personality"
                and lsda.startswith(frame["lsda"]) and not any(lsda[len(frame["lsda"]):]), "LSDA linkage")
        entry["frame"] = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()
                          if k in ("range", "personality", "cie", "cfa", "lsda", "types")}
        entry["lsda_section"] = lsda.hex()
    return entry


def capture(build):
    out, peers, controls = {}, {}, {}
    for lane in LANES:
        out[lane], controls[lane] = {}, {}
        for role, cgu in UNITS.items():
            objs, funcs = extract(build, lane + str(cgu))
            row = function(objs, funcs, role, True)
            out[lane][role] = row
            for extra in {"extend": ["reserve", "list_drop"], "bridge": ["list_complete"],
                          "consume": ["encoder", "expand", "grow"]}[role]:
                ref = function(objs, funcs, extra)
                k = lane if extra == "encoder" else extra
                require(peers.setdefault(k, ref)["raw"] == ref["raw"], "shared helper " + k)
                if extra != "grow":
                    require(only({r["symbol"] for r in row["fields"] if r["role"] == extra}) == ref["symbol"],
                            "same-build symbol " + extra)
            if role == "bridge":
                for control in ("extend", "worker", "consume"):
                    n = only(size for name, (_, _, _, size) in funcs.items() if NAMES[control] in name)
                    require(n not in {"extend": (769,), "worker": (215,), "consume": (688, 656)}[control],
                            "revisit old mismatch")
                    controls[lane][control] = n
                aux, names = extract(build, lane + str(cgu), "libbatch.librecord.record.")
                grow = function(aux, names, "grow")
                require(grow["symbol"] == only(r["symbol"] for r in row["fields"] if r["role"] == "grow"),
                        "same-build grow_one")
                controls[lane]["grow"] = len(bytes.fromhex(grow["raw"]))
                require(controls[lane]["grow"] == 38, "revisit growth control")
                print(lane, "24 CGU controls", controls[lane])
            print(lane, role, cgu, len(bytes.fromhex(row["raw"])), len(row["fields"]), row["sha256"])
        require(only(r["symbol"] for r in out[lane]["extend"]["fields"] if r["role"] == "bridge")
                == out[lane]["bridge"]["symbol"], "bridge symbol across builds")
    return dict(rows=out, helpers=peers, control_extents=controls)


def check_capture(actual, stored):
    # Cargo hashes absolute RUSTFLAGS remap arguments into dependency metadata.
    # Permit *only* a bijection of final legacy Rust symbol disambiguators.
    forward, backward = {}, {}
    count = 0
    def check(a, b, key=None):
        nonlocal count
        require(type(a) == type(b), "field type")
        if isinstance(a, dict):
            require(a.keys() == b.keys(), "field set")
            for k in a:
                check(a[k], b[k], k)
        elif isinstance(a, list):
            require(len(a) == len(b), "table length")
            for x, y in zip(a, b):
                check(x, y)
        elif key == "symbol":
            require(forward.setdefault(a, b) == b and backward.setdefault(b, a) == a, "symbol alias")
            if a != b:
                pat = r"(_ZN.*)17h[0-9a-f]{16}E"
                m, n = re.fullmatch(pat, a), re.fullmatch(pat, b)
                require(m and n and m[1] == n[1], "symbol stem")
                count += 1
        else:
            require(a == b, "capture differs at " + str(key))
    check(actual, stored)
    print("different legacy symbol occurrences", count,
          "distinct labels", sum(a != b for a, b in forward.items()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    blob = (json.dumps(capture(args.build), indent=1) + "\n").encode()
    output = HERE / "compiler.json"
    if args.record:
        output.write_bytes(blob)
    check_capture(json.loads(blob), json.loads(output.read_bytes()))
    print("fresh capture", len(blob), sha(blob))
    print("stored compiler.json", len(output.read_bytes()), sha(output.read_bytes()))
