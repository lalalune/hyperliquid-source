#!/usr/bin/env python3
"""Issue 3911 tcp-reports question: which functions call the codec timing observer 0x47855c0 of node 115, and does the
rebuilt frame poll call its observer? observer_calls.py [TARGET_DIR]. Static reads only; nothing is executed."""
import pathlib, re, struct, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
OBSERVER = 0x47855C0
POLLS = {0x2B788E0: 0x2B79E2E, 0x2B7A290: 0x2B7B523, 0x5AB4390: 0x5AB5B4D, 0x5AB5BE0: 0x5AB6CDC}


def sections(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    names = rows[shstrndx][4]
    return {data[names + r[0]:data.index(b"\0", names + r[0])].decode(): r for r in rows}


def main():
    data = NODE.read_bytes()
    secs = sections(data)
    slots = []
    for name, r in secs.items():
        if r[1] == 4:
            for o in range(r[4], r[4] + r[5], 24):
                off, info, add = struct.unpack_from("<QQq", data, o)
                if add == OBSERVER and info & 0xFFFFFFFF == 8:
                    slots.append(off)
    print("#115 relative slots holding 0x47855c0:", [hex(s) for s in slots])
    text = secs[".text"]
    code, base = data[text[4]:text[4] + text[5]], text[3]
    for m in re.finditer(rb"\xff[\x15\x25]", code):
        o = m.start()
        if base + o + 6 + struct.unpack_from("<i", code, o + 2)[0] in slots:
            site = base + o
            owner = next((hex(a) for a, b in POLLS.items() if a <= site < b), "outside the four polls")
            print(f"#115 indirect call through the slot at {site:#x} ({owner})")
    if len(sys.argv) < 2:
        return
    binary = pathlib.Path(sys.argv[1]) / "release" / "frames"
    nm = subprocess.run(["nm", "-S", "-C", str(binary)], capture_output=True, text=True, check=True).stdout.splitlines()
    record = next(int(l.split()[0], 16) for l in nm if l.endswith("net_utils::tcp::asynchronous::Compression::record"))
    poll = next(l.split() for l in nm if "TcpRead<S>::read_bytes::{{closure}}" in l)
    start, size = int(poll[0], 16), int(poll[1], 16)
    relocs = subprocess.run(["readelf", "-rW", str(binary)], capture_output=True, text=True, check=True).stdout.splitlines()
    rslots = {int(l.split()[0], 16) for l in relocs if l.split()[2:3] == ["R_X86_64_RELATIVE"] and int(l.split()[3], 16) == record}
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", f"--start-address={start:#x}", f"--stop-address={start + size:#x}",
                          str(binary)], capture_output=True, text=True, check=True).stdout
    calls = [l.split(":")[0].strip() for l in dis.splitlines() if "call" in l and any(f"# {s:x} " in l for s in rslots)]
    print(f"rebuild Compression::record at {record:#x}; frame poll {size} bytes; calls through its slot at {calls}")


if __name__ == "__main__":
    main()
