"""Rebuild only the Rust objects that own dispatch tables, without reading the target."""
from contextlib import nullcontext
import importlib.util
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
SER = "RE-005-node115-serialization-"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require  # noqa: E402
from unwind_compare_115 import Object  # noqa: E402

# Keys are build recipes, values are owner VA and compiler symbol fragment.
# Symbol hashes and object filenames do not identify an instantiation.
RECIPES = {
    "fork-cgu": {0x16087A0: "_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h"},
    "msg": {0x2B6AEA0: "6Packet"},
    "vec-writer-twins/ordered": {0x2CD6DE0: "5Enum6"},
    "vec-writer-twins/plain": {0x5820410: "5Enum6"},
    "body9": {0x581D360: "5Body9"},
    "envelope12-vec": {0x542CC40: "5probe2go"},
    "codec-wave5": {0x2CEAF00: "18AbciStreamGreeting"},
    "codec-wave6": {0x5AAC7C0: "17GossipRpcResponse"},
    "batch-cleanup": {0x5861E30: "cost"},
    "peer-chain/lower": {0x2CD79C0: "12bincode_forkmNt", 0x2CD7AC0: "12bincode_forkyNt",
                         0x2CD7BB0: "12bincode_forkjNt", 0x5822490: "varint_decode_u32_slow",
                         0x58225C0: "varint_decode_u64_slow", 0x5822710: "varint_decode_usize_slow"},
    "peer-chain/upper": {0x5821150: "12bincode_forkmNt", 0x5821250: "12bincode_forkyNt",
                         0x5821340: "12bincode_forkjNt"},
    "abci-greeting-decode-from-slice": {0x5821AA0: "17decode_from_slice"},
    "enum-size-encoders/usize": {0x58200F0: "5Enum6"},
    "enum-size-encoders/ordered": {0x2CD6AA0: "5Enum6"},
    "enum-size-encoders/boxed": {0x542CFC0: "6enum122go"},
    "forward-frame-encoders/size": {0x581EC90: "12ForwardFrame"},
    "forward-frame-encoders/vec": {0x581F160: "12ForwardFrame"},
    "forward-frame-encoders/body": {0x581DC30: "5Body9"},
}


def load(path):
    spec = importlib.util.spec_from_file_location("owner_" + path.parent.name.replace("-", "_"), path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def keep(module, out):
    # Give this private module an already managed build directory. Its build()
    # normally discards the object files before returning the reduced records.
    module.tempfile = SimpleNamespace(TemporaryDirectory=lambda *a, **kw: nullcontext(str(out)))


def compile_owner(recipe, out, cache):
    name, _, variant = recipe.partition("/")
    if name == "fork-cgu":
        load(ITEMS / "RE-005-node115-bincode-fork-cgu-reloc-placements/rebuild.py").build(out)
        return
    if name == "body9":
        load(ITEMS / "RE-005-i3929-serialization-rebuild-body9-writer/replay.py").build(out)
        return
    packet = ITEMS / (SER + name)
    if name == "peer-chain":
        peer = load(packet / "build.py")
        peer.compile_probe(out, peer.allocator(cache / "peer-cargo"), upper=variant == "upper")
        return
    owner = load(packet / "rebuild.py")
    keep(owner, out)
    if name in ("enum-size-encoders", "forward-frame-encoders"):
        lib, program, _, _, units = next(w for w in owner.WINDOWS if w[3] in RECIPES[recipe])
        owner.build(lib, program, units)
    elif name == "vec-writer-twins":
        keep(owner.fde_packet, out)
        window, = [w for w in owner.WINDOWS if w["va"] in RECIPES[recipe]]
        owner.fde_packet.build_thin(packet / "harness", window)
    elif name == "batch-cleanup":
        owner.build(owner.shared["allocator"](cache / "batch-cargo"))
    elif name == "codec-wave5":
        owner.build("abci_greeting", 4, 16, False)
    elif name == "codec-wave6":
        owner.build("gossip_rpc_response", 4)
    else:
        owner.build()


def companion(obj, ref, siblings):
    """Resolve an imported anonymous constant by its defined ELF symbol, never by target bytes."""
    name = obj.symbol(ref)
    hits = []
    for sibling in siblings:
        for ptr, kind, section, value, size in sibling.syms:
            if kind == 1 and section and sibling.text(ptr) == name:
                hits.append((sibling, section, value, size))
    result, = hits
    return result


def literals(obj, rels, table, folder):
    siblings, rows = None, []
    for pos, (kind, ref, add) in rels:
        if kind != 2:
            continue
        src = obj
        _, typ, sec, value, size = obj.syms[ref]
        if sec == table:
            continue
        external = not sec
        if external and obj.symbol(ref).startswith("anon."):
            if siblings is None:
                siblings = []
                for path in sorted(folder.glob("*.o")):
                    data = path.read_bytes()
                    if data[:4] == b"\x7fELF" and b"anon." in data:
                        siblings.append(Object(data))
            src, sec, value, size = companion(obj, ref, siblings)
        if not sec or not src.section_name(sec).startswith(".rodata"):
            continue
        require(not src.relocations(sec), "pointer-bearing literal")
        section = src.section(sec)
        entry = src.sh[sec][9]
        if entry:
            require(src.sh[sec][2] & 16 and value % entry == 0 and size in (0, entry), "mergeable constant")
            size = entry
        elif not size:
            require(typ == 3 and value == 0, "whole section literal")
            size = len(section)
        require(0 < size <= len(section)-value, "literal bounds")
        rows.append(dict(field=pos, addend=add, section_offset=value, entry_size=entry,
                         external=external, data=section[value:value+size].hex()))
    return rows


def facts(recipe, folder):
    """Require a whole zero-filled PC32 array referring back to the selected function."""
    results = {}
    glob = "target/release/deps/app-*.bincode_cgu_lib-*.o" if recipe == "fork-cgu" else "**/*.o"
    for path in sorted(folder.glob(glob)):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        obj = Object(raw)
        for symbols, section, start, size in obj.functions():
            if start or size != len(obj.section(section)):
                continue
            for va, part in RECIPES[recipe].items():
                if not any(part in name for name in symbols):
                    continue
                rels = sorted(obj.relocations(section).items())
                for k, (kind, ref, add) in rels:
                    _, _, table, value, _ = obj.syms[ref]
                    if kind != 2 or not table or not obj.section_name(table).startswith(".rodata"):
                        continue
                    rows = sorted(obj.relocations(table).items())
                    if not rows or not all(obj.syms[sym][2] == section for _, (_, sym, _) in rows):
                        continue
                    require(va not in results and add == -4 and value == 0, "ambiguous table or base")
                    require(obj.sh[table][8] == 4 and obj.section(table) == bytes(4 * len(rows)), "table section")
                    cells = []
                    for offset, (typ, sym, delta) in rows:
                        require(typ == 2 and offset == 4 * len(cells), "PC32 cell order")
                        cells.append([offset, obj.syms[sym][3], delta])
                    body = obj.section(section)
                    results[va] = (body, dict(owner=hex(va), recipe=recipe, size=size, sha256=digest(body),
                        lea_field=k, fields=[[pos, typ, a] for pos, (typ, _, a) in rels], cells=cells,
                        literals=[] if recipe == "fork-cgu" else literals(obj, rels, table, path.parent)))
    require(results.keys() == RECIPES[recipe].keys(), f"missing compiler dispatch in {recipe}")
    return results


def collect():
    cache = ROOT / "work/i3907-dispatch-tables"
    cache.mkdir(parents=True, exist_ok=True)
    for recipe in RECIPES:
        with tempfile.TemporaryDirectory(dir=cache) as folder:
            compile_owner(recipe, Path(folder), cache)
            yield from facts(recipe, Path(folder)).items()
