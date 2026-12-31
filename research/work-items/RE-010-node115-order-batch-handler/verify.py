#!/usr/bin/env python3
"""RE-010. Order batch staging and the two preparation paths."""
import argparse
import csv
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

ARMS = (14,)
sys.path.insert(0, str(ROOT / "tools"))
import order_gate_checks_115 as c

DELAY = HERE.parent / "RE-010-node115-action-delay-seconds"
CONSUMERS = {0x2e41890: 0x2c28f20, 0x59d68f0: 0x5561980}
PREPARE = {0x2c28f20: (0x2d417c0, 0x2d40ae0), 0x5561980: (0x59308b0, 0x592fd30)}


def function(image, start):
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def check_sites(image, entry):
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows


def group_names(image):
    ops = d.decode(function(image, 0x241b550), 0x241b550)
    table = d.dest(ops[0x241b563])
    require(table == 0x5eca24, "group table")
    entries = struct.unpack_from("<4i", image.blob, image.offset(table))
    rows = []
    for rel, expected, name in zip(entries, (0x241b573, 0x241b63d, 0x241b5a7, 0x241b5d7),
                                   ("na", "normalTpsl", "positionTpsl", "p"), strict=True):
        start = table + rel
        require(start == expected, "grouping destination")
        ins = next(i for i in ops.values() if i.address >= start and i.mnemonic == "lea"
                   and "rip" in i.op_str)
        ptr = d.dest(ins)
        pos = image.offset(ptr)
        require(image.blob[pos:pos+len(name)] == name.encode(), "grouping string")
        rows.append(dict(start=hex(start), literal=hex(ptr), name=name))
    return rows


def stage(image, start):
    # Three records, two shares. Distinct byte patterns expose stray
    # padding reads and incorrect strides. The allocator and memcpy
    # are host calls. No general-purpose allocator is executed.
    target, shares = c.NODES, c.VALS
    sizes = []

    def alloc(m):
        sizes.append(m.get(c.RDI, 64))
        return target if len(sizes) == 1 else shares

    def memcpy(m):
        at, src, n = (m.get(r, 64) for r in (c.RDI, c.RSI, c.RDX))
        require((at, src, n) == (shares, c.REC2, 64), "share copy")
        c.put(m, at, bytes(m.mem[src+i] for i in range(n)))
        return at

    image.slots[0x64df508] = 0x7e000020
    m = c.new_machine(image, {image.slots[0x64df480]: alloc, 0x7e000020: memcpy})
    for r, v in ((c.RDI, c.OUT), (c.RSI, c.REC1), (c.RDX, c.KEYP), (c.RCX, c.STATE)):
        m.set_reg(r, v)
    c.put(m, c.REC1, bytes(range(88)))
    c.put(m, c.TBL, bytes(range(168)))
    c.put(m, c.REC2, bytes(range(64)))
    for off, word in enumerate((12, c.TBL, 3, 6, c.REC2, 2)):
        c.put_word(m, c.REC1 + 8*off, word)
    m.pc = start
    for _ in range(260):
        if m.pc in (0x2e41a4b, 0x59d6ad9):
            require(image.fetch(m.pc).target == CONSUMERS[start], "consumer call")
            require(m.get(c.RSI, 64) == c.STATE and m.get(c.RDX, 64) == c.KEYP, "user and state")
            at = m.get(c.RCX, 64)
            header = [m.load(at+8*i, 8) for i in range(6)]
            require(header == [3, target, 3, 2, shares, 2] and sizes == [168, 64], "headers")
            require(bytes(m.mem[at+i] for i in range(48, 76)) == bytes(range(48, 76)), "builder")
            require(m.load(at+80, 8) == m.load(c.REC1+80, 8), "group copy")
            require(all(m.mem.get(target+i) == i for i in range(168) if i % 56 != 55), "row bytes")
            require(all(target+i not in m.mem for i in (55, 111, 167)), "padding written")
            require(bytes(m.mem[shares+i] for i in range(64)) == bytes(range(64)), "shares")
            return dict(call=hex(m.pc), allocated=sizes, header=header,
                        rows=[bytes(m.mem[target+56*i+j] for j in range(55)).hex() for i in range(3)])
        # The shared evaluator stops at scalar moves. Only these four
        # sites use this local interpretation, with operands pinned in sites.tsv.
        if m.pc in (0x2e4193d, 0x59d69bb, 0x2e41a0f, 0x59d6a95):
            ins = image.fetch(m.pc)
            at = m.address(m.operand(ins))
            reg = image.data[ins.modrm] >> 3 & 7
            if m.pc in (0x2e4193d, 0x59d69bb):
                require(ins.key == (0x0f, 0x10) and ins.rep == 0xf2, "movsd")
                m.xmm[reg] = m.load(at, 8).to_bytes(8, "little") + bytes(8)
            else:
                require(ins.key == (0x0f, 0x13), "movlps")
                m.store(at, 8, int.from_bytes(m.xmm[reg][:8], "little"))
            m.pc += ins.size
        else:
            m.step()
    raise ValueError("staging step bound")


def drive(image, start, asset, disabled, group, bid):
    m = c.new_machine(image, {})
    for r, v in ((c.RDI, c.OUT), (c.RSI, c.STATE), (c.RDX, c.KEYP), (c.RCX, c.REC1)):
        m.set_reg(r, v)
    c.put(m, c.KEYP, bytes(range(20)))
    c.put(m, c.REC1, bytes(88))
    c.put(m, c.STATE+0x3858, bytes(range(64)))
    c.put_word(m, c.REC1+8, c.TBL)
    c.put_word(m, c.REC1+16, 0 if asset is None else 3)
    c.put_word(m, c.REC1+0x50, group, 4)
    c.put_word(m, c.REC1+0x54, bid, 4)
    m.mem[c.STATE+0x42ac] = disabled
    if asset is not None:
        c.put_word(m, c.TBL+0x20, asset, 4)
    m.pc, which = start, None
    for _ in range(150):
        if m.pc in (0x2c292bc, 0x2c292fa, 0x5561d23, 0x5561d64):
            at = m.get(c.cpu.RSP, 64) + (0x70 if start == 0x2c28f20 else 0x80)
            m.step()
            return m.load(at, 2), 0
        if m.pc in (0x2c28ff0, 0x2c294d2, 0x5561a51, 0x5561f4a):
            ins = m.image.fetch(m.pc)
            which = ins.target
            require(m.get(c.RCX, 64) == c.STATE, "state")
            off = m.get(c.RDX, 64)
            require(bytes(m.mem[off+i] for i in range(20)) == bytes(range(20)), "user copy")
            rsp = m.get(c.cpu.RSP, 64) - 8
            m.set_reg(c.cpu.RSP, rsp)
            m.store(rsp, 8, m.pc + ins.size)
            m.pc = which
        if m.pc in (0x2d41855, 0x2d40b72, 0x5930947, 0x592fdc8):
            require(m.image.fetch(m.pc).target == 0x3bf0630, "delay destination")
            require(m.get(c.RCX, 64) == c.TBL and m.get(c.R8, 64) == c.TBL+3*56, "span")
            off = m.get(c.RSI, 64)
            require(bytes(m.mem[off+i] for i in range(64)) == bytes(range(64)), "configuration")
            return which, m.get(c.RDX, 64)
        m.step()
    raise ValueError("routing step bound")


def paths(image):
    lines = ["consumer\tfirst_asset\tdisabled\tgroup\tparameter\tcallee_or_status\tpriority"]
    for start, (perp, spot) in PREPARE.items():
        for asset in (None, 0, 9999, 10000, 109999, 110000, 99999999, 100000000, 0xffffffff):
            for flag in (0, 1):
                for group in range(4):
                    bid = 0xf0000001
                    result = drive(image, start, asset, flag, group, bid)
                    if asset is None:
                        expected = (0x6e, 0)
                    elif 10000 <= asset < 110000 or asset >= 100000000:
                        expected = (0x108, 0) if flag else (spot, bid if group == 3 else 0)
                    else:
                        expected = (perp, bid if group == 3 else 0)
                    require(result == expected, "first asset route")
                    fields = (hex(start), asset, flag, group, bid, hex(result[0]), result[1])
                    lines.append("\t".join(map(str, fields)))
    return "\n".join(lines) + "\n"


def verify(write=False):
    data = d.NODE.read_bytes()
    image = d.read_target(data)
    entry = entries(image)
    require(entry == {
        ("central", 14): (0x2c168e0, 0x2bdaafa, "order"),
        ("direct", 14): (0x2e41890, 0x2bdbf55, "order"),
        ("timed", 14): (0x59d68f0, 0x55f9e51, "order")}, "wrong arm")
    sites = check_sites(image, entry)
    relative = image.relative()
    require(relative[0x64df480] == 0x6355830, "allocator")
    imports = [(k, a, s) for off, k, a, s in image.relocations() if off == 0x64df508]
    (kind, addend, symbol), = imports
    sym = image.named[".dynsym"]["offset"] + symbol*24
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", data, sym)[0]
    require((kind, addend, data[name:name+7]) == (6, 0, b"memcpy\0"), "copy import")
    model = c.cpu.Image(data)
    staged = {hex(a): stage(model, a) for a in CONSUMERS}
    vectors = paths(model)
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__,
                  groups=group_names(image), checked_functions=sites, staging=staged,
                  paths_sha256=d.digest(vectors.encode()),
                  seconds_sha256=d.digest((DELAY / "seconds.tsv").read_bytes()),
                  inputs={name: d.digest((ROOT / name).read_bytes()) for name in [
                      "tools/order_gate_checks_115.py", "tools/decimal_scaled_u64.py",
                      "src/action-wire/src/delay/seconds.rs", "src/action-dispatch/src/order_batch.rs",
                      "src/action-dispatch/tests/order_batch.rs"]})
    for path, text in [(HERE / "records.json", json.dumps(packet, indent=2, sort_keys=True) + "\n"),
                       (HERE / "paths.tsv", vectors)]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")
    print(len(sites), "FDEs,", sum(f["site_count"] for f in sites.values()), "sites,",
          len(staged), "staging traces,", len(vectors.splitlines())-1, "preparation routes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    verify(parser.parse_args().write)
