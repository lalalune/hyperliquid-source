"""Rebuild and place Shell::wait_inner in node #115. No node execution."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-009-i3910-storage-dec24-shell-files"
TARGET = ROOT / "artifacts/node/115/hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
T, N = 0x1535FD0, 1614
SYMBOL = "_RNvMNtCs26GiaAPYswP_4base5shellNtB2_5Shell10wait_inner"
ROW = "node115-storage-3910-dec24-1535fd0"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as uc


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


elf = load("vectors", HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def one(items, what):
    values = list(items)
    check(len(values) == 1, f"{what}: {len(values)} candidates")
    return values[0]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def clean(name):
    return re.sub(r"\.llvm\.[0-9]+$", "", name)


def frame_record(rec):
    # Preserve all encoded bytes except the personality and LSDA address fields.
    return {k: rec[k].hex() if isinstance(rec[k], bytes) else
            [list(site) for site in rec[k]] if k == "sites" else
            list(rec[k]) if k == "types" else rec[k] for k in (*uc.FIELDS, "sites")}


def fields(rel):
    return [dict(offset=f["offset"], width=f["width"], kind=f["kind"], addend=f["addend"],
                 symbol=clean(f["symbol"]), literal=f["data"]["bytes"] if
                 f["data"] and not f["data"]["relocations"] else None) for f in rel]


def build(folder, variant=None):
    # Only use the previous packet's compiler recipe and object parser. No target
    # call map, saved destinations or old records are passed to the predictor.
    old = load("shell_build", OLD / "verify.py")
    folder.mkdir()
    home = folder / "cargo"
    home.mkdir()
    if variant == "keep":
        shutil.copytree(OLD / "harness", folder / "harness")
        old.HERE = folder
        path = folder / "harness/base/shell.rs"
        before = path.read_text()
        expr = '    (a.contains("2>&1") as usize)'
        check(before.count(expr) == 1, "searches variant anchor")
        path.write_text(before.replace(expr,
            "    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());\n" + expr))
    old.tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(folder)))
    env = os.environ.copy()
    try:
        os.environ.update(CARGO_HOME=str(home), CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")
        old.build(["neg_inline_ok"] if variant == "inline" else [])
    finally:
        os.environ.clear()
        os.environ.update(env)
    check(not list(home.iterdir()), "Cargo home used")
    functions = {}
    objects = []
    for path in sorted(folder.glob("*.o")):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        obj = uc.Object(data)
        objects.append(obj)
        for name, body, rel in old.named(old.fp.Obj(data)).functions():
            functions.setdefault(clean(name), []).append((body, rel, obj))
    raw, rel, obj = one(functions[SYMBOL], "compiled root")
    print(f"rustc {variant or 'original'}: {len(raw)} B, {len(rel)} fields, sha256 {sha(raw)}, empty CARGO_HOME")
    if variant == "inline":
        return raw
    sec = one((i for names, i, at, size in obj.functions()
               if SYMBOL in names and not at and size == len(raw)), "root section")
    result = dict(symbol=SYMBOL, source_sha256=sha(raw), fields=fields(rel),
                  unwind=frame_record(obj.frame(sec, 0)))
    if variant is None:
        # Keep compiler section classes and adjacency of non-mergeable constants.
        pos = one((i for i in range(len(obj.sh)) if obj.section(i) == b"2>&1"), "needle")
        result["literal_sections"] = [
            dict(section=i, flags=obj.sh[i][2], entry_size=obj.sh[i][9],
                 alignment=obj.sh[i][8], data=obj.section(i).hex()) for i in range(pos, pos + 4)]
        result["definitions"] = {}
        for f in rel:
            if f["offset"] not in (0x4e2, 0x502, 0x509):
                continue
            sym = f["symbol"]
            other, sec, size = one(((part, sec, size) for part in objects
                for nm, k, sec, start, size in part.syms if k == 1 and size and not start
                and part.text(nm) == sym), sym)
            defs = []
            for off, (kind, idx, add) in sorted(other.relocations(sec).items()):
                name = other.symbol(idx)
                entry = dict(offset=off, kind=kind, addend=add, symbol=clean(name))
                if name.startswith("anon."):
                    _, _, tab, start, size2 = other.syms[idx]
                    entry["literal"] = other.section(tab)[start:start + size2].hex()
                defs.append(entry)
            result["definitions"][clean(sym)] = dict(data=other.section(sec)[:size].hex(), relocations=defs)
    else:
        # This supplementary build forces a by-reference io::Error destructor
        # in the two out-of-line diagnostics while preserving the entire caller.
        helpers = {}
        for name in (f["symbol"] for f in result["fields"]):
            if not any(x in name for x in ("2fu8tmp_path", "2fu11ensure_dirs",
                       "7Display3fmt", "10wait_inner", "10format_err", "7process5ChildE",
                       "7process7CommandE", "12format_inner", "4Once4call", "18handle_alloc_error",
                       "7Command3new", "7Command3arg", "16panic_in_cleanup")):
                continue
            choices = functions[name]
            b, r, _ = next((x for x in choices if x[2] is obj), choices[0])
            helpers[name] = dict(data=b.hex(), fields=fields(r))
        result["helpers"] = helpers
    return result


def rebuild(raw):
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("rustc 1.95.0 (59807616e 2026-04-14)" in version
          and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print(version.strip())
    with tempfile.TemporaryDirectory() as tmp:
        a = build(Path(tmp) / "main")
        b = build(Path(tmp) / "keep", "keep")
        neg = build(Path(tmp) / "inline", "inline")
    helpers = b.pop("helpers")
    check(a["source_sha256"] == sha(raw), "rebuild differs from upstream unlinked bytes")
    for key in b:
        check(a[key] == b[key], f"changed caller {key} with destructor retention")
    check(neg != raw and (len(neg) != N or not bp.compare(neg, raw, a["fields"])["relocation_qualified"]),
          "source negative matched")
    a.update(helpers=helpers, rustc=version.strip(), source_negative=dict(
        cfg="neg_inline_ok", bytes=len(neg), sha256=sha(neg)))
    return a


def blinded():
    img = elf.Image(TARGET, True)
    check(sha(img.data) == DIGEST, "wrong target")
    text = img.sections[".text"]
    at = text["offset"] + T - text["address"]
    img.data = img.data[:at] + bytes(N) + img.data[at + N:]
    check(img.read(".text", T, N) == bytes(N), "erasure")
    return img


def section(img, name):
    sec = img.sections[name]
    return sec["address"], img.read(name, sec["address"], sec["size"])


def unwind(img, compiler, personality):
    ui = uc.Image(img.data, {personality: "rust_eh_personality"})
    rec = ui.frame(T)
    check(rec["range"] == N and img.frames[T]["end"] == T + N, "FDE extent")
    hdr, data = section(img, ".eh_frame_hdr")
    check(data[:4] == b"\x01\x1b\x03\x3b" and len(data) ==
          12 + struct.unpack_from("<I", data, 8)[0] * 8, "unwind header")
    fde = one((hdr + y for x, y in struct.iter_unpack("<ii", data[12:]) if hdr + x == T),
              "unwind header lookup")
    check(rec["fde"] == fde, "unwind header FDE")
    slot = ui.cies[rec["cie_va"]]["personality_slot"]
    check(img.got[slot] == personality, "personality")
    target = frame_record(rec)
    check(compiler == target, "compiler vs target unwind")
    check(len(target["sites"]) == 17 and [0x541, 0x14, 0x577, 0] in target["sites"],
          "shared error cleanup")
    # Byte-for-byte controls including the previous source's different error cleanup.
    for key in ("cfa", "cie", "lsda"):
        bad = bytearray.fromhex(compiler[key])
        bad[-1] ^= 1
        check(dict(compiler, **{key: bad.hex()}) != target, key)
    bad = bytes.fromhex(compiler["lsda"])
    marker = b"\xc1\x0a\x14\xf7\x0a\x00"
    check(bad.count(marker) == 1, "LSDA site")
    stale = bad.replace(marker, b"\xc1\x0a\x14\xd9\x0b\x00")
    check(dict(compiler, lsda=stale.hex()) != target, "old cleanup accepted")
    check(dict(compiler, personality="other") != target, "personality corruption")
    return dict(fde=fde, cie=rec["cie_va"], lsda=rec["lsda_va"], personality=personality,
                personality_slot=slot, target=target, differences=[])


def registry():
    rows = [w for w in bp.load_registry(ROOT)["windows"] if w.get("target") == "node115"]
    owners = [w["id"] for w in rows if w["start"] < T + N and w["end"] > T]
    check(owners == [ROW], f"expected sole owner, got {owners}")
    # Never pass the owning registration (including its target SHA) to placement.
    return {r["id"].removeprefix("node115-"): r for r in rows if r["id"] != ROW}


class Predictor:
    def __init__(self, img, rows, compiled):
        self.img, self.rows, self.compiled = img, rows, compiled
        self.ro, self.constants = section(img, ".rodata")
        self.candidates, self.witnesses, self.edges = {}, {}, []
        self.fields = {f["offset"]: f for f in compiled["fields"]}
        self.bindings = {}
        self.got, data = section(img, ".got")
        self.end_got = self.got + len(data)

    def read(self, a, n):
        check(a + n <= T or a >= T + N, "read inside hidden function")
        return self.img.read(".text", a, n)

    def fde(self, a):
        return self.img.frames[a]["end"] - a

    def witness(self, key, role=None):
        row = self.rows[key]
        start, size = row["start"], row["end"] - row["start"]
        check(self.fde(start) == size and sha(self.read(start, size)) == row["target_body_sha256"],
              f"disjoint witness {key}")
        if role:
            check(clean(row["label"].split()[-1]) == role, f"symbol {role}")
        self.witnesses[key] = start
        return start

    def edge(self, at, opcode):
        op = bytes.fromhex(opcode)
        data = self.read(at, len(op) + 4)
        check(data.startswith(op), f"opcode {at:#x}")
        result = elf.rel32(data, at, len(op))
        self.edges.append(dict(instruction=at, opcode=opcode, destination=result))
        return result

    def literal(self, data):
        return [self.ro + m.start() for m in re.finditer(re.escape(data), self.constants)]

    def sym(self, text):
        return one({f["symbol"] for f in self.fields.values() if text in f["symbol"]}, text)

    def census(self, name):
        if name not in self.candidates:
            probe = self.compiled["helpers"][name]
            b, fields = bytes.fromhex(probe["data"]), probe["fields"]
            self.candidates[name] = sorted(
                a for a in self.img.frames if self.fde(a) == len(b)
                and (a + len(b) <= T or a >= T + N)
                and bp.compare(b, self.read(a, len(b)), fields)["relocation_qualified"])
        return self.candidates[name]

    def slot(self, entry):
        return one((a for a, v in self.img.got.items()
                    if v == entry and self.got <= a < self.end_got), f"GOT for {entry:#x}")

    def code(self, part, entry):
        name = self.sym(part)
        check(entry in self.img.frames and entry != T, name)
        if name in self.compiled["helpers"]:
            check(entry in self.census(name), f"helper template {name}")
        self.bindings[name] = entry
        return entry

    def symbols(self):
        for part, key in (
                ("12format_inner", "thinlto-141e3a0"),
                ("16panic_in_cleanup", "std-1680cab"),
                ("4Once4call", "std-5c87d50"),
                ("7Command3new", "thinlto-5c94cb0"),
                ("7Command3arg", "thinlto-5c94bb0"),
                ("7Command5spawn", "thinlto-5c84a40"),
                ("7Process4wait", "std-5c94a80"),
                ("_rjem_malloc", "native-w3-tls-0315"),
                ("_rjem_sdallocx", "native-w3-tls-0320")):
            self.code(part, self.witness(key, self.sym(part)))
        key = "reserve-failure-141e251"
        check(self.rows[key]["label"] == "alloc::alloc::handle_alloc_error", "allocator wrapper")
        self.code("18handle_alloc_error", self.witness(key))
        close = one((at for at, info, add in self.img.relas(".rela.dyn")
                     if info & 0xffffffff == 6 and not add and
                     self.img.symbol(info >> 32, True)[0] == "close"), "GLOB_DAT close")
        check(self.got <= close < self.end_got, "close slot")
        self.bindings["close"] = close
        plt, data = section(self.img, ".plt")
        self.bindings["_Unwind_Resume"] = one(
            (plt + m.start() for m in re.finditer(b"\xff\x25", data)
             if self.img.imports.get(elf.rel32(data, plt, m.end())) == "_Unwind_Resume"),
            "unwind PLT")
        self.code("4word4word", self.witness("foundation-registration-retry-1501360"))
        for part in ("2fu8tmp_path", "2fu11ensure_dirs"):
            self.code(part, one(self.census(self.sym(part)), part))
        writer = self.witness("storage-3910-dec24-15024a0")
        for off, part in ((0x2f, "4word4word"), (0x8e, "2fu8tmp_path")):
            check(self.edge(writer + off, "ff15") == self.slot(self.bindings[self.sym(part)]),
                  f"writer {part}")
        copier = self.witness("storage-3910-dec24-15028f0")
        check(self.edge(copier + 0x1a5, "ff15") == self.slot(T), "incoming directory-copy call")

    def literals(self):
        sections = self.compiled["literal_sections"]
        needle, fmt, flag, shell = [bytes.fromhex(s["data"]) for s in sections]
        check(needle == b"2>&1" and sections[0]["flags"] == 18 and sections[0]["entry_size"] == 4
              and all(s["flags"] == 2 for s in sections[1:]), "literal classes")
        check(flag == b"-c" and shell == b"/bin/sh", "command inputs")
        redirect = one(self.literal(fmt + flag + shell), "ordered command constants")
        # Three occurrences sit in non-mergeable encoded formats. Only the
        # fourth is a freestanding 4-byte SHF_MERGE entry.
        occurrences = self.literal(needle)
        embedded = set()
        for encoded in (b"\xc0\x03 > \xc0\x05 2>&1\0", b"\x01(\xc0\x12) > /dev/null 2>&1\0", fmt):
            embedded.add(one(self.literal(encoded), "encoded redirect") + encoded.index(needle))
        standalone = one(set(occurrences) - embedded, "mergeable redirection test")
        self.literal_groups = dict(needle_hits=occurrences, format_members=sorted(embedded),
                                   command_group=redirect, flag_hits=len(self.literal(flag)))
        self.data = {}
        for f in self.fields.values():
            if f["literal"] is None:
                continue
            data = bytes.fromhex(f["literal"])
            self.data[f["offset"]] = (standalone if data == needle else redirect + len(fmt)
                                       if data == flag else one(self.literal(data), repr(data)))
        output = self.witness("i3927-startup-output-1536720")
        check(self.edge(output + 0x23, "488d35") == self.data[0x24f] == redirect + len(fmt + flag)
              and self.edge(output + 0x47, "488d35") == self.data[0x224], "command line constants")
        for off, part in ((0x37, "7Command3new"), (0x5b, "7Command3arg"), (0x6f, "7Command3arg")):
            check(self.edge(output + off, "ff15") == self.slot(self.bindings[self.sym(part)]),
                  "command output constructor")

    def display_and_contains(self):
        output = self.witness("i3927-startup-output-1536720")
        plain = self.edge(output + 0x11f, "488d05")
        self.code("4core3fmt7Display3fmt", plain)
        for key, off in (("foundation-curl-15354f0", 0x1cb), ("foundation-curl-1535930", 0xf7)):
            pos = self.witness(key) + off
            check(self.edge(pos, "ff15") == self.slot(self.bindings[self.sym("4word4word")])
                  and self.edge(pos + 14, "4c8d35") == plain and
                  self.edge(pos + 29, "488d35") == one(self.literal(b"\x0a/tmp/curl.\xc0\0"), "curl"),
                  "curl path display")
        # A separate caller asserts contains on the restart style. Trace its
        # 26-byte needle, boolean test and the str::pattern panic Location.
        restart = 0x1534ff0
        check(self.fde(restart) == 0x4ff, "restart caller")
        pos = restart + 0x1c
        text = b'--restart-style LoopParentassertion failed: cmd.contains("--restart-style LoopParent")'
        check(self.edge(pos, "488d3d") == one(self.literal(text), "restart assertion")
              and self.read(pos + 7, 11) == bytes.fromhex("be1a0000004889da4c89f1")
              and self.read(pos + 23, 4) == bytes.fromhex("84c00f84"), "contains boolean")
        contains = self.edge(pos + 18, "e8")
        check(contains == (plain + self.fde(plain) + 15) & -16 and self.fde(contains) == 1186,
              "next aligned FDE")
        loc = self.edge(contains + 0x492, "488d15")
        path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/str/pattern.rs"
        check(self.img.read(".data.rel.ro", loc + 8, 16) == struct.pack("<QII", len(path), 1811, 73)
              and self.img.read(".rodata", self.img.got[loc], len(path)) == path, "pattern.rs")
        self.code("15is_contained_in", contains)

    def diagnostics(self):
        for part in ("10wait_inner0", "10wait_inners_0"):
            name = self.sym(part)
            template = self.compiled["helpers"][name]
            fmt = one((x for x in template["fields"] if x["offset"] == 0x34), name)
            addr = one(self.literal(bytes.fromhex(fmt["literal"])), "diagnostic format")
            selected = one((a for a in self.census(name)
                            if elf.rel32(self.read(a, 115), a, 0x34) == addr), name)
            self.code(part, selected)
            check(self.edge(selected + 0x31, "488d3d") == addr, "diagnostic operand")
            for off, op, frag in ((0xf, "488d05", "NtB6_7Display3fmt"), (0x3d, "e8", "10format_err")):
                dest = self.edge(selected + off, op)
                check(self.bindings.get(self.sym(frag), dest) == dest, "different shared diagnostics")
                self.code(frag, dest)
            drop = self.edge(selected + 0x4a, "e8")
            check(drop == self.edge(selected + 0x60, "e8") and self.fde(drop) == 209,
                  "common io::Error cleanup")

    def process_drops(self):
        output = self.witness("i3927-startup-output-1536720")
        command = self.code("7process7CommandE", self.edge(output + 0xc1, "e8"))
        check(command == self.edge(output + 0xfe, "e8") == self.edge(output + 0x2a9, "e8"),
              "normal and exceptional Command cleanup")
        # The other module uses both alternative drop instances in one
        # spawn/wait FDE. Exclude that pair together, then test the choice.
        other = 0x1565460
        check(self.fde(other) == 0x9e5 and
              self.edge(other + 0x637, "e8") == self.bindings[self.sym("7Command5spawn")] and
              self.edge(other + 0x99, "e8") == self.bindings[self.sym("7Process4wait")], "other process")
        alt = self.edge(other + 0x680, "e8")
        check(alt == self.edge(other + 0x994, "e8") != command
              and set(self.census(self.sym("7process7CommandE"))) == {alt, command}, "drop pair")
        name = self.sym("7process5ChildE")
        other_child = self.edge(other + 0x956, "e8")
        children = self.census(name)
        check(other_child in children and len(children) == 2, "Child candidates")
        for child in children:
            for f in self.compiled["helpers"][name]["fields"]:
                check(f["symbol"] == "close"
                      and self.edge(child + f["offset"] - 2, "ff25" if f["offset"] == 57 else "ff15") == self.bindings["close"],
                      "child FD cleanup")
        child = self.code("7process5ChildE", one(set(children) - {other_child}, "Child"))
        check(0 < command - child < 0x200 and 0 < alt - other_child < 0x200, "drop neighborhoods")

    def lazy(self):
        start = self.witness("fp-foundation-build-mode-1560a40")
        cell = self.edge(start + 0x1d, "488d05")
        check(self.edge(start, "8b05") == self.edge(start + 0x33, "488d3d") == cell + 24
              and self.edge(start + 0x52, "ff15") == self.slot(self.bindings[self.sym("4Once4call")]),
              "cached command-line summary")
        table = self.edge(start + 0x3a, "488d0d")
        loc = self.edge(start + 0x41, "4c8d05")
        self.objects = []
        for offset, addr, section_name, offsets in (
                (0x4e2, cell, ".data", [0]), (0x502, table, ".data.rel.ro", [24, 32]),
                (0x509, loc, ".data.rel.ro", [0])):
            sym = self.fields[offset]["symbol"]
            definition = self.compiled["definitions"][sym]
            data = bytes.fromhex(definition["data"])
            check(self.img.read(section_name, addr, len(data)) == data, "static data")
            rels = definition["relocations"]
            check([r["offset"] for r in rels] == offsets and
                  sorted(a - addr for a in self.img.got if addr <= a < addr + len(data)) == offsets,
                  "data relocation positions")
            for rel in rels:
                check(rel["kind"] == 1 and rel["addend"] == 0, "data pointer")
                dest = self.img.got[addr + rel["offset"]]
                if addr == cell:
                    check("9ARGUMENTS0" in rel["symbol"]
                          and dest == self.witness("foundation-build-mode-arguments-1568de0"), "initializer")
                elif addr == table:
                    check("8LazyLock" in rel["symbol"] and self.fde(dest) == 78, "Once vtable")
                    if rel["offset"] == 32:
                        check(dest == self.witness("btree-once-w12-155fd80"), "call_once_force")
                else:
                    text = bytes.fromhex(rel["literal"]).removesuffix(b"\0")
                    check(self.img.read(".rodata", dest, len(text)) == text and
                          text.endswith(b"/library/std/src/sync/once.rs"), "Once location")
                self.objects.append(dict(address=addr, offset=rel["offset"], pointee=dest))
            self.bindings[sym] = addr

    def place(self, raw):
        self.symbols()
        self.literals()
        self.display_and_contains()
        self.diagnostics()
        self.process_drops()
        self.lazy()
        out = bytearray(raw)
        placed = []
        last = 0
        for f in self.compiled["fields"]:
            pos, kind, name = f["offset"], f["kind"], f["symbol"]
            check(last <= pos <= N - 4 and f["width"] == 4 and raw[pos:pos + 4] == bytes(4)
                  and kind in (2, 4, 9), "ELF field")
            last = pos + 4
            sym = self.data[pos] if pos in self.data else self.bindings[name]
            value = self.slot(sym) if kind == 9 and name != "close" else sym
            disp = value + f["addend"] - (T + pos)
            struct.pack_into("<i", out, pos, disp)
            placed.append(dict(offset=pos, kind=kind, symbol=name, symbol_or_import=sym,
                               value=value, addend=f["addend"], displacement=disp,
                               rip_destination=value + f["addend"] + 4))
        check(len(placed) == 65, "relocation count")
        return bytes(out), dict(fields=placed, matches=self.candidates, witnesses=self.witnesses,
                                xrefs=self.edges, objects=self.objects, literals=self.literal_groups)


def controls(raw, placed, truth, fields, report, predictor):
    covered = {f["offset"] + i for f in fields for i in range(4)}
    for f in fields:
        at = f["offset"]
        bad = bytearray(placed)
        bad[at] ^= 1
        check(bp.compare(raw, bad, fields)["relocation_qualified"] and
              not bp.compare(placed, bad, [])["raw_equal"], "field corruption")
    for at in (0, 8, 36, 0x11a, 0x456, 0x62c):
        check(at not in covered, "chosen corruption overlaps field")
        bad = bytearray(truth)
        bad[at] ^= 1
        check(not bp.compare(raw, bad, fields)["relocation_qualified"], "opcode corruption")
    wrong = [dict(fields[0], offset=fields[0]["offset"] + 1), *fields[1:]]
    check(not bp.compare(raw, truth, wrong)["relocation_qualified"], "shifted field")
    alternatives = {}
    for part in ("7process5ChildE", "7process7CommandE", "18handle_alloc_error"):
        name = one((s for s in report["matches"] if part in s), part)
        first = next(f for f in report["fields"] if f["symbol"] == name)
        alternate = one(set(report["matches"][name]) - {first["symbol_or_import"]}, name)
        # For the allocator the unplaced operand is a GOT slot. Test that
        # alternative via the real slot, not by substituting a code address.
        if first["kind"] == 9:
            alternate = predictor.slot(alternate)
        alternatives[part] = [first["offset"], alternate]
    alternatives["embedded_redirect"] = [0x106, report["literals"]["format_members"][0]]
    alternatives["swapped_diagnostic"] = [0x2d9, next(f["value"] for f in report["fields"]
                                                       if f["offset"] == 0x345)]
    for at, alt in alternatives.values():
        bad = bytearray(placed)
        struct.pack_into("<i", bad, at, alt - (T + at + 4))
        check(bp.compare(raw, bad, fields)["relocation_qualified"] and
              not bp.compare(bad, truth, [])["raw_equal"], "incorrect alternative")
    return dict(incorrect_destination=alternatives, field_flips=len(fields), opcode_flips=6,
                shifted_mask_rejected=True, stale_lsda_rejected=True, personality_rejected=True,
                cie_cfi_lsda_corruptions=3)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    check(args.rebuild or not args.write, "regeneration requires --rebuild")
    raw = (OLD / "bodies.bin").read_bytes()[1490:1490 + N]
    compiled = rebuild(raw) if args.rebuild else json.loads((HERE / "compiler.json").read_bytes())
    check(len(raw) == N and sha(raw) == compiled["source_sha256"], "upstream raw slice")
    p = Predictor(blinded(), registry(), compiled)
    frame = unwind(p.img, compiled["unwind"], p.witness("std-5cad7b0", "rust_eh_personality"))
    placed, report = p.place(raw)
    print(f"predicted {len(report['fields'])} fields with {N} target bytes erased, sha256 {sha(placed)}")
    # This is the first time the target body enters the comparison.
    target = TARGET.read_bytes()
    check(sha(target) == DIGEST, "changed target")
    text = p.img.sections[".text"]
    at = text["offset"] + T - text["address"]
    truth = target[at:at + N]
    before, after = bp.compare(raw, truth, compiled["fields"]), bp.compare(placed, truth, [])
    check(before["relocation_qualified"] and after["raw_equal"],
          f"mismatch {after['raw_difference_offsets']}")
    for delta in (-1, 1):
        check(not bp.compare(placed, target[at + delta:at + N + delta], [])["raw_equal"], "shifted FDE")
    tests = controls(raw, placed, truth, compiled["fields"], report, p)
    print(f"unplaced {before['raw_equal_bytes']}/{N}, "
          f"outside fields {before['equal_non_relocation_bytes']}/{before['non_relocation_bytes']}, "
          f"placed {after['raw_equal_bytes']}/{N}, no masks")
    print("unwind: complete FDE range, CIE, CFA, personality and 17 LSDA sites equal")
    print("rejected +/-1 shifts and controls", json.dumps(tests))
    row = dict(start=T, end=T + N, source_offset=0, source_length=N, source_body_sha256=sha(placed),
               target_body_sha256=sha(truth), compiled_symbol=SYMBOL, relocations=[], raw=before,
               placed=after, placement=report, unwind=frame, controls=tests)
    report = dict(target_sha256=DIGEST, registry_id=ROW, records=[row])
    for path, data in (("compiler.json", encode(compiled)), ("placed.bin", placed),
                       ("comparison.json", encode(report))):
        if args.write:
            (HERE / path).write_bytes(data)
        else:
            check((HERE / path).read_bytes() == data, f"replay mismatch: {path}")
    print("PASS", "regenerated" if args.write else "replayed", ROW)


if __name__ == "__main__":
    main()
