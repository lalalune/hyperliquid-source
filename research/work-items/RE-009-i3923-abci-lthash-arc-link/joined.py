"""Batch probe with the ABCI caller passing a mapped iterator."""
import io
import struct
import sys

from elftools.elf.elffile import ELFFile

import backend
import batch
import revm
from revm import HERE, h, u, SHA, require


def model(source):
    src = batch.model(source)
    # Keep the explicit release function in the root module. Move the map
    # to the caller so the table only depends on the iterator of keys.
    src = src.replace("mod rowerror {\n    use super::Report;", "")
    src = src.replace("\n}\nstruct OwnedError", "\nstruct OwnedError")
    src = src.replace("rowerror::", "").replace("pub enum RowError", "enum RowError")
    src = src.replace("pub unsafe fn release_error", "unsafe fn release_error")
    src = src.replace("    fn ext_batch(t: &mut Table, iter: Keys);", "")
    src = src.replace("Keys(rows.into_iter())", "rows.into_iter().map(|(k, _)| k)")
    src = src.replace("iter: Keys", "iter: impl Iterator<Item = Key>")
    return src.replace("for k in iter.0.map(|(key, _)| key)", "for k in iter")


def dispatch(t, elf, caller):
    # The six signed offsets are relative to the table base, not their slots.
    start = 0x3c27d10
    expected = [0x7d, 0x7d, 0x75, 0x66, 0x66, 0x7d]

    def read(addr, size):
        section, = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and
                    s["sh_addr"] <= addr and addr+size <= s["sh_addr"]+s["sh_size"]]
        i = addr-section["sh_addr"]
        return section.data()[i:i+size]

    data = []
    for addr, reader in [(start, t.read), (caller["linked_va"], read)]:
        body = reader(addr, 530)
        require(body[0x50:0x56] == bytes.fromhex("4883f8057710"), "tag limit")
        table = addr+93+struct.unpack_from("<i", body, 89)[0]
        require(addr != start or table == 0x7b3784, "node table")
        raw = reader(table, 24)

        def decode(buf):
            return [table+x-addr for x in struct.unpack("<6i", buf)]

        require(decode(raw) == expected and decode(reader(table+1, 24)) != expected, "table")
        for i in range(6):
            bad = bytearray(raw)
            bad[4*i] ^= 1
            require(decode(bad) != expected, "changed case")
        data.append(dict(caller=addr, table=table, raw=raw.hex(), targets=[addr+x for x in expected]))
    return data


def compare(p, node, t, source, commands):
    result = batch.compare(p, node, t, source, commands, joined=True)
    rows = result["rows"]
    require(len(rows) == 33 and len({r["linked_va"] for r in rows.values()}) == 33, "extent count")
    require(len(result["calls"]) == len({c[0] for c in result["calls"]}) == 76, "call census")
    elf = ELFFile(io.BytesIO((p/"linked").read_bytes()))
    result["dispatch"] = dispatch(t, elf, rows["0x3c27d10"])
    # Preserve both complete unequal bodies so the unwind blocks are
    # inspectable even after the temporary candidate ELF is removed.
    text = elf.get_section_by_name(".text")
    for key, record in result["mismatch"].items():
        addr, size, digest = record["linked"]
        start = addr-text["sh_addr"]
        data = text.data()[start:start+size]
        require(revm.sha(data) == digest, "linked extent")
        record["linked_hex"] = data.hex()
        record["node_hex"] = node.body(int(key, 16)).hex()
    return result


if __name__ == "__main__":
    node, t = h.Node(), u.Target()
    revm.graph(True)

    def build():
        return revm.build(node, t, backend, True, sys.modules[__name__])

    result = build()
    require(result == build(), "build drift")
    print(SHA)
    for key in ["dispatch", "batch"]:
        print(key, result[key])
    for va, row in result["rows"].items():
        print(va, row["comparison"])
    for call in result["calls"]:
        print(*map(hex, call))
    for va, diff in result["mismatch"].items():
        print("mismatch", va, diff["target"], diff["linked"])
    path = HERE/"joined.json"
    if "--record" in sys.argv:
        path.write_bytes(h.dump(result))
    require(path.read_bytes() == h.dump(result), "record drift")
