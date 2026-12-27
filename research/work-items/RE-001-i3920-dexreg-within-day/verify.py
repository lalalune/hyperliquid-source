#!/usr/bin/env python3
"""RE-001 #3920: compile the dex-registry one-day window test and compare it with node #115 0x3be11d0."""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3BE11D0, 0x3BE132A
CALLERS = [0x2C4B729, 0x55B0AC6, 0x55B67C6]
SLOT = 0x64E7C78
SYMBOL = "within_day::within_day"
MAX_AT = 0x4679D0
# Object field offset, ELF relocation type, addend, built symbol (None: compiler data), node #115 destination, check.
SITES = [
    (33, 2, -4, None, 0x459AC0, "const"),
    (39, 9, -4, "support::duration_from_secs", 0x64E0F70, "got"),
    (132, 9, -4, "<chrono::naive::time::NaiveTime>::overflowing_add_signed", 0x64E0F78, "got"),
    (238, 9, -4, "<chrono::naive::date::NaiveDate>::add_days", 0x64E0AA0, "got"),
    (289, 2, -4, None, MAX_AT, "max"),
    (296, 2, 4, None, MAX_AT + 8, "max"),
    (303, 2, 0, None, MAX_AT + 4, "max"),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return out.stdout.split("\n")[:len(names)]


def extract(elf, sym):
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    target = table.get_symbol(r["r_info_sym"])
                    check(target["st_info"]["type"] != "STT_SECTION", "section-relative field")
                    name = target.name
                    if name.startswith(".LCPI"):
                        sec = elf.get_section(target["st_shndx"])
                        width = sec["sh_entsize"] or 8
                        name = "const:" + sec.data()[target["st_value"]:target["st_value"] + width].hex()
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name))
    edges.sort()
    names = demangle([e[3] for e in edges])
    return body, [(o, t, a, n, d) for (o, t, a, n), d in zip(edges, names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found, objects = [], {}
        for obj in sorted(Path(tmp, "release/deps").glob("within_day-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            symtab = elf.get_section_by_name(".symtab")
            for s in symtab.iter_symbols():
                if s["st_info"]["type"] == "STT_OBJECT" and s["st_shndx"] != "SHN_UNDEF":
                    sec = elf.get_section(s["st_shndx"])
                    if sec["sh_type"] != "SHT_NOBITS":
                        objects[s.name] = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
            funcs = [s for s in symtab.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                if name.split(".llvm.")[0] == SYMBOL:
                    found.append(extract(elf, sym))
        check(len(found) == 1, "missing or ambiguous symbol")
        body, edges = found[0]
        out = []
        for e in edges:
            data = bytes.fromhex(e[3][6:]) if e[3].startswith("const:") else objects.get(e[3], b"")
            out.append(e + (data,))
        return body, out


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    check(fdes.get(START) == END, "FDE extent")

    def read(va, size):
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                return data[seg["p_offset"] + va - seg["p_vaddr"]:seg["p_offset"] + va - seg["p_vaddr"] + size]
        raise ValueError("unmapped %#x" % va)

    dyn = {p: (i, a) for p, i, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    body = read(START, END - START)
    facts = {}
    for off, _, addend, _, dst, how in SITES:
        got = START + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(got == dst, "destination at +%d" % off)
        if how == "got":
            info, value = dyn[dst]
            check(info == 8 and value in fdes, "GOT slot %#x" % dst)
            facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, value)
        elif how == "max":
            check(dst == MAX_AT + addend + 4, "MAX field at +%d" % off)
            facts[off] = "NaiveDateTime::MAX %#x + %d" % (MAX_AT, addend + 4)
        else:
            facts[off] = "constant %#x" % dst
    check(dyn.get(SLOT) == (8, START), "GOT slot of the function")
    owners = []
    for caller in CALLERS:
        call = read(caller - 2, 6)
        check(call[:2] == b"\xff\x15" and caller + 4 + struct.unpack_from("<i", call, 2)[0] == SLOT, "caller %#x" % caller)
        owner = [(a, b) for a, b in fdes.items() if a <= caller < b]
        check(len(owner) == 1, "caller FDE")
        owners.append(owner[0])
    return body, facts, read, owners


def compare(body, edges, captured, read=None):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, t, a) for o, t, a, *_ in edges] == [(o, t, a) for o, t, a, *_ in SITES], "relocation layout")
    mask = set()
    for (off, _, _, raw, name, data), site in zip(edges, SITES):
        if site[3] is None:
            if site[5] == "const":
                check(raw.startswith("const:") and len(data) == 8, "constant at +%d" % off)
                if read is not None:
                    check(read(site[4], 8) == data, "constant bytes at +%d" % off)
            else:
                check(raw.startswith("anon.") and len(data) == 12, "MAX data at +%d" % off)
                if read is not None:
                    check(read(MAX_AT, 12) == data, "NaiveDateTime::MAX bytes")
        else:
            check(name == site[3], "source symbol at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, edges, captured, read):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target +345", body, edges, flip(captured, 345)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(1, edges[1][:4] + ("std::time::Duration::from_secs_f64",) + edges[1][5:]), captured),
             ("other constant", body, swap(0, edges[0][:5] + (struct.pack("<d", 3600.0),)), captured),
             ("other MAX", body, swap(4, edges[4][:5] + (edges[4][5][:-1] + b"\x00",)), captured)]
    for label, b, e, c in cases:
        try:
            compare(b, e, c, read)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise ValueError("control accepted: " + label)


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-i3920-dexreg-within-day/verify.py', 'RE-001-i3920-dexreg-within-day a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14) Python 3.12.3 pyelftools 0.33', 'clean cargo +1.95.0 build --release --offline --locked', '   Compiling autocfg v1.5.1 (src/node-runtime/vendor/autocfg-1.5.1)', '   Compiling num-traits v0.2.19 (src/node-runtime/vendor/num-traits-0.2.19)', '   Compiling chrono v0.4.38 (src/node115-base/vendor/chrono-0.4.38)', 'warning: unexpected `cfg` condition value: `bench`', '504 | #![cfg_attr(feature = "bench", feature(test))] // lib stability features as per RFC #507', '   Compiling support v0.1.0 (research/work-items/RE-001-i3920-dexreg-within-day/support)', 'warning: `chrono` (lib) generated 1 warning', '   Compiling node115-dexreg-within-day v0.1.0 (research/work-items/RE-001-i3920-dexreg-within-day)', '    Finished `release` profile [optimized] target(s) in 4.17s', 'clean cargo +1.95.0 build --release --offline --locked', '   Compiling autocfg v1.5.1 (src/node-runtime/vendor/autocfg-1.5.1)', '   Compiling num-traits v0.2.19 (src/node-runtime/vendor/num-traits-0.2.19)', '   Compiling chrono v0.4.38 (src/node115-base/vendor/chrono-0.4.38)', 'warning: unexpected `cfg` condition value: `bench`', '504 | #![cfg_attr(feature = "bench", feature(test))] // lib stability features as per RFC #507', '   Compiling support v0.1.0 (research/work-items/RE-001-i3920-dexreg-within-day/support)', 'warning: `chrono` (lib) generated 1 warning', '   Compiling node115-dexreg-within-day v0.1.0 (research/work-items/RE-001-i3920-dexreg-within-day)', '    Finished `release` profile [optimized] target(s) in 4.59s', 'rejected opcode +0 - difference outside relocation fields', 'rejected target +100 - difference outside relocation fields', 'rejected target +345 - difference outside relocation fields', 'rejected short - extent', 'rejected placed - unplaced field', 'rejected missing relocation - relocation layout', 'rejected other callee - source symbol at +39: std::time::Duration::from_secs_f64', 'rejected other constant - constant bytes at +33', 'rejected other MAX - NaiveDateTime::MAX bytes', 'object 5541574156534883ec284889f38b476889442420488b47604889442418f20f100500000000ff150000000089d6b900ca9a3b48f7e14889c189f04801c14883d20048b8ffffffffffffff7f4839c1480f43c84885d2480f45c848bab394d626e80b2e114889c848f7e248c1ea1a69c200ca9a3b29c1488d74241c4c8d7424084c89f7ff1500000000488b44241048b908ac1c5a643bdfff4801c148ba105839b4c876beff4839d1766d48b9000000004057ffff4801c148ba81aefeff7faefeff4839d172518b6c2408448b7c240c8b7c241848b9572951cea0c8451848f7e94889d648c1ee3f48c1ea0d01d6ff150000000085c0742089442408896c240444893c244889e1488d542404418b0639030f9cc07429eb39c7442408000000004c8d3500000000488d0d00000000488d1500000000418b0639030f9cc075128b023943040f92c075088b013943080f92c04883c4285b415e415f5dc3', 'target 5541574156534883ec284889f38b476889442420488b47604889442418f20f1005cb8887fcff1575fd8f0289d6b900ca9a3b48f7e14889c189f04801c14883d20048b8ffffffffffffff7f4839c1480f43c84885d2480f45c848bab394d626e80b2e114889c848f7e248c1ea1a69c200ca9a3b29c1488d74241c4c8d7424084c89f7ff1520fd8f02488b44241048b908ac1c5a643bdfff4801c148ba105839b4c876beff4839d1766d48b9000000004057ffff4801c148ba81aefeff7faefeff4839d172518b6c2408448b7c240c8b7c241848b9572951cea0c8451848f7e94889d648c1ee3f48c1ea0d01d6ff15def78f0285c0742089442408896c240444893c244889e1488d542404418b0639030f9cc07429eb39c7442408000000004c8d35db6688fc488d0ddc6688fc488d15d16688fc418b0639030f9cc075128b023943040f92c075088b013943080f92c04883c4285b415e415f5dc3', '{', '  "component": "dex-registry",', '  "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",', '  "start": 62788048,', '  "end": 62788394,', '  "symbol": "within_day::within_day",', '  "source_sha256": "4e800c8774387efd65ddb026baf056505607feebfb26b232d5052189747ab36b",', '  "target_body_sha256": "30d56da443d3359c5a97cd7da9ffe15f746ff4f230c2f6fc6ddf85994e599247",', '  "raw_equal": 318,', '  "non_relocation_equal": 318,', '  "differing_offsets": [', '    33,', '    34,', '    35,', '    36,', '    39,', '    40,', '    41,', '    42,', '    132,', '    133,', '    134,', '    135,', '    238,', '    239,', '    240,', '    241,', '    289,', '    290,', '    291,', '    292,', '    296,', '    297,', '    298,', '    299,', '    303,', '    304,', '    305,', '    306', '  ],', '  "got_slot": 105806968,', '  "callers": [', '    46446377,', '    89852614,', '    89876422', '  ],', '  "caller_fdes": [', '    [', '      46429792,', '      46453481', '    ],', '    [', '      89836064,', '      89859867', '    ],', '    [', '      89859872,', '      89883675', '    ]', '  ],', '  "relocations": [', '    {', '      "offset": 33,', '      "width": 4,', '      "kind": 2,', '      "addend": -4', '    },', '    {', '      "offset": 39,', '      "width": 4,', '      "kind": 9,', '      "addend": -4', '    },', '    {', '      "offset": 132,', '      "width": 4,', '      "kind": 9,', '      "addend": -4', '    },', '    {', '      "offset": 238,', '      "width": 4,', '      "kind": 9,', '      "addend": -4', '    },', '    {', '      "offset": 289,', '      "width": 4,', '      "kind": 2,', '      "addend": -4', '    },', '    {', '      "offset": 296,', '      "width": 4,', '      "kind": 2,', '      "addend": 4', '    },', '    {', '      "offset": 303,', '      "width": 4,', '      "kind": 2,', '      "addend": 0', '    }', '  ],', '  "bindings": [', '    {', '      "offset": 33,', '      "source": "compiler data, 8 bytes",', '      "target": "constant 0x459ac0"', '    },', '    {', '      "offset": 39,', '      "source": "support::duration_from_secs",', '      "target": "GOT 0x64e0f70 -> RELATIVE 0x15ed960 (FDE start)"', '    },', '    {', '      "offset": 132,', '      "source": "<chrono::naive::time::NaiveTime>::overflowing_add_signed",', '      "target": "GOT 0x64e0f78 -> RELATIVE 0x162a9a0 (FDE start)"', '    },', '    {', '      "offset": 238,', '      "source": "<chrono::naive::date::NaiveDate>::add_days",', '      "target": "GOT 0x64e0aa0 -> RELATIVE 0x16290d0 (FDE start)"', '    },', '    {', '      "offset": 289,', '      "source": "compiler data, 12 bytes",', '      "target": "NaiveDateTime::MAX 0x4679d0 + 0"', '    },', '    {', '      "offset": 296,', '      "source": "compiler data, 12 bytes",', '      "target": "NaiveDateTime::MAX 0x4679d0 + 8"', '    },', '    {', '      "offset": 303,', '      "source": "compiler data, 12 bytes",', '      "target": "NaiveDateTime::MAX 0x4679d0 + 4"', '    }', '  ],', '  "data_hex": {', '    "33": "000000000018f540",', '    "289": "ded6ff7f7f510100ffc99a3b",', '    "296": "ded6ff7f7f510100ffc99a3b",', '    "303": "ded6ff7f7f510100ffc99a3b"', '  }', '}', '318/346 raw equal, 318/318 outside relocation fields', '$ python3 tests/test_dexreg_within_day_115.py', '..', '----------------------------------------------------------------------', 'Ran 2 tests in 0.702s', '', 'OK', '$ CARGO_TARGET_DIR=work/wd cargo +1.95.0 test --release --offline --locked --manifest-path research/work-items/RE-001-i3920-dexreg-within-day/Cargo.toml', '   Compiling autocfg v1.5.1 (src/node-runtime/vendor/autocfg-1.5.1)', '   Compiling num-traits v0.2.19 (src/node-runtime/vendor/num-traits-0.2.19)', '   Compiling chrono v0.4.38 (src/node115-base/vendor/chrono-0.4.38)', '   Compiling support v0.1.0 (research/work-items/RE-001-i3920-dexreg-within-day/support)', '   Compiling node115-dexreg-within-day v0.1.0 (research/work-items/RE-001-i3920-dexreg-within-day)', '    Finished `release` profile [optimized] target(s) in 4.86s', '     Running unittests main.rs (work/wd/release/deps/within_day-183d0792903eee2d)', 'running 2 tests', 'test tests::overflow_saturates_to_max ... ok', 'test tests::one_day_window ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    captured, facts, read, owners = target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured, read)
    controls(body, edges, captured, read)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(component="dex-registry", target_sha256=SHA, start=START, end=END, symbol=SYMBOL,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, got_slot=SLOT, callers=CALLERS, caller_fdes=[list(o) for o in owners],
                  relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                  bindings=[dict(offset=e[0], source=e[4] if s[3] else "compiler data, %d bytes" % len(e[5]),
                                 target=facts[e[0]]) for e, s in zip(edges, SITES)],
                  data_hex={str(e[0]): e[5].hex() for e, s in zip(edges, SITES) if s[3] is None})
    text = json.dumps(record, indent=2) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%d/%d raw equal, %d/%d outside relocation fields" % (record["raw_equal"], len(body),
          record["non_relocation_equal"], record["non_relocation_equal"]))


if __name__ == "__main__":
    main()
