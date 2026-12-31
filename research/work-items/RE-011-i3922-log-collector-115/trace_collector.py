"""Observe collector entries and exits inside the #115 scan. No node process."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SCAN = HERE.parent / "RE-011-i3922-get-logs-scan"
sys.path.insert(0, str(SCAN))
import scan

x = scan.x
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x16BFFA0, 0x16C0596


def need(ok, why):
    if not ok:
        raise ValueError(why)


def read_record(mem, ptr):
    def word(off):
        return mem.read(ptr + off, 8)

    def optional(off):
        need(word(off) == 1, "missing block/log position")
        return word(off + 8)

    def digest(off):
        tag = mem.read(ptr + off, 1)
        need(tag in (0, 1), "hash tag")
        return mem.bytes_at(ptr + off + 1, 32).hex() if tag else None

    need(word(0x50) <= 4, "topic count")
    return dict(block_number=optional(0), block_timestamp=optional(16),
                transaction_index=optional(32), log_index=optional(48),
                topics=[mem.bytes_at(word(72) + j * 32, 32).hex() for j in range(word(80))],
                data_len=word(104), address=mem.bytes_at(ptr + 120, 20).hex(),
                block_hash=digest(144), transaction_hash=digest(177), removed=mem.read(ptr + 210, 1))


def observe(image, case):
    run = scan.Scan(image)
    m = run.m
    mem, step = m.memory, m.step
    active = None
    events = []

    def trace(ins):
        nonlocal active
        if ins.va == START:
            need(active is None, "nested collector")
            result, output, budget, block, stack = [m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.R8, x.RSP)]
            number = mem.read(block + 0x220, 8)
            desc = case["blocks"][str(number)]
            need(mem.read(stack + 8, 8) == len(desc.get("receipts", [])), "receipt count")
            need(mem.read(stack + 16, 1) == 0, "removed")
            active = dict(number=number, before=mem.read(budget, 8), prefix=mem.read(output+16, 8),
                          bytes_cloned=0, hash_reads=0)
            active["base"] = (result, output, budget)
        elif ins.va in (0x16C02A3, 0x16C01E4):
            active["bytes_cloned" if ins.va == 0x16C02A3 else "hash_reads"] += 1
        elif ins.va == 0x16C043D:
            result, output, budget = active.pop("base")
            need(m.regs[x.RAX] == result, "collector return")
            tag = mem.read(result, 1)
            need(tag in (36, 40), "collector tag")
            ptr, size = mem.read(output + 8, 8), mem.read(output + 16, 8)
            need(active["prefix"] <= size <= 4096, "result length")
            rows = [read_record(mem, ptr + i * 216) for i in range(active["prefix"], size)]
            need(len(rows) == active["bytes_cloned"], "clone count")
            active.update(tag=tag, after=mem.read(budget, 8), rows=rows)
            events.append(active)
            active = None
        return step(ins)

    m.step = trace
    poll = run.run(case)
    need(active is None, "no collector exit")
    if poll["outcome"] == "logs":
        need(poll["logs"] == [row for event in events for row in event["rows"]], "poll logs")
    return poll, events


def render():
    if not __debug__:
        raise ValueError("the scan interpreter requires assertions")
    image = x.load_image(expected=TARGET)
    need(image.exact_fde(START) == (START, END), "collector extent")
    old = (SCAN / "scan_vectors.jsonl").read_bytes()
    need(sha256(old).hexdigest() == "eca8bf8da049dac409afd1c4def557384622c36f6b1525fe4a4dd398518464b1", "vectors")
    calls = []
    for case, line in zip(scan.vectors(), old.splitlines(), strict=True):
        poll, events = observe(image, case)
        need(poll == json.loads(line), "scan " + case["name"])
        calls.append(dict(name=case["name"], events=events))
    print(len(calls), "scans", sum(len(row["events"]) for row in calls), "calls")
    return ("\n".join(json.dumps(c, sort_keys=True, separators=(",", ":")) for c in calls) + "\n").encode()
