#!/usr/bin/env python3
"""RE-012 #11360: the HTTP request #115 sends, its limits, and the unset address override.

    python3 -B verify.py               # rerun everything and compare with the retained files
    python3 -B verify.py --self-test   # also require every byte patch to change the vectors
    python3 -B verify.py --write       # rewrite the retained files

Nothing here opens a socket or executes the node. native.py interprets the pinned bytes.
"""
import json
import re
import struct
import sys

import native as N
from native import HERE, X

BUILD, TLS_BUILD = 0x15C86F0, 0x475C2E0
# Every client in #115: (function, `mov qword [rax+0x30], 0` that stores url_to_socket_addr = None).
SITES = {N.NEW: 0x15A0315, 0x15A6680: 0x15A68D9, 0x158CDC0: 0x158D0A4}
NONE = bytes.fromhex("48c7403000000000")
# hyper texts the Rust client repeats; presence only, their use is not measured here.
TEXTS = """error trying to connect|tcp connect error|Network unreachable|error reading a body from connection
connection closed before message completed|end of file before message length reached|message head is too large
unexpected EOF during chunk size line|Invalid chunk size line: Invalid Size|invalid chunk size: overflow
Invalid chunk size linear white space|invalid chunk extension contains newline|Invalid chunk size LF
Invalid chunk body CR|Invalid chunk body LF|Invalid chunk end LF|Invalid trailer end LF
invalid HTTP version parsed|invalid HTTP status-code parsed|invalid HTTP header parsed
invalid content-length parsed|unexpected transfer-encoding parsed""".replace("\n", "|").split("|")

REQUESTS = [  # name, chain byte, body
    ("local", 0, '{"a":1}'), ("testnet", 2, '{"a":1}'), ("mainnet", 3, '{"a":1}'), ("one-byte", 3, "x"),
    ("ten", 3, "0123456789"), ("hundred", 0, "y" * 100), ("thousand", 0, "z" * 1000),
    ("utf8", 2, '{"\u00e9":"\u4e16"}'), ("empty", 3, ""),
]
FLOWS = [  # name, scripted results of the response head and of the body, status, reply bytes
    ("ok", ("ready", "ready"), 200, b'{"status":"ok"}'),
    ("waits", ("pending", "ready", "pending", "pending", "ready"), 200, b"ok"),
    ("status-500", ("ready", "ready"), 500, b"no"),
    ("status-302", ("ready", "ready"), 302, b""),
    ("invalid-utf8", ("ready", "ready"), 200, b"\xffa"),
    ("head-error", ("error",), 200, b""),
    ("head-late", ("pending", "late"), 200, b""),
    ("body-error", ("ready", "error"), 200, b""),
    ("body-late", ("ready", "pending", "late"), 200, b""),
]
CONTROLS = [
    ("override_tag", 0x15A0315, NONE.hex(), "48c7403001000000"),
    ("tls_minimum", 0x15A0375, "66c784249c0000000104", "66c784249c0000000204"),
    ("content_type_length", 0x2AE8D6D, "41b910000000", "41b90f000000"),
    ("version_field", 0x2AE8C95, "c684244801000002", "c684244801000001"),
    ("encoder_space", 0x2E7AE8F, "c6043820", "c6043821"),
]


def request(n, chain, body):
    """One request of the send future: URL and, from ENCODE, the bytes before the body."""
    n.send(chain, body.encode(), ["ready", "ready"])
    url = n.formats[1]
    host, path = url.split("/")[2], "/" + url.split("/", 3)[3]
    if n.formats[0] + "exchange" != url or n.sent_with == 0:
        raise X.Halt("URL")
    head, length = n.head(host.encode(), path.encode())
    if length != len(body.encode()):
        raise X.Halt("body length")
    return host, path, head.decode()


def requests(n):
    rows = ["name\tchain\thost\tpath\tbody\thead"]
    for name, chain, body in REQUESTS:
        host, path, head = request(n, chain, body)
        head = head.replace("\r", "\\r").replace("\n", "\\n")
        rows.append("\t".join((name, str(chain), host, path, body, head)))
    return rows


def flows(n):
    rows = ["name\tsteps\tstatus\treply\tevents\tseconds\tcontexts\tprinted\tresult"]
    for name, steps, status, reply in FLOWS:
        result = n.send(3, b"{}", steps, reply, status)
        rows.append("\t".join((name, ",".join(steps), str(status), reply.hex(), ",".join(n.events),
                               ",".join("%g" % s for s in n.seconds), ",".join(n.formats[2:]),
                               json.dumps(n.printed), result)))
    return rows


def client(n):
    seconds, last = n.new_client(0)
    config, builder = n.config, n.builder

    def word(at, size):
        return int.from_bytes(config[at:at + size], "little")
    flags, protocols = struct.unpack_from("<IH", builder, 0x40)
    settings = struct.unpack_from("<Q", n.settings, 0x90 - 0x58 + 0x50)[0]
    return ["field\tvalue", "url_to_socket_addr_tag\t%d" % word(0x20, 8), "enforce_http\t%d" % word(0x70, 1),
            "connect_timeout_nanos\t%#x" % word(0x48, 4), "happy_eyeballs_nanos\t%d" % word(0x58, 4),
            "happy_eyeballs_seconds\t%d" % word(0x50, 8), "keep_alive_nanos\t%#x" % word(0x68, 4),
            "tls_flags\t%#x" % flags, "tls_min\t%d" % (protocols & 0xFF), "tls_max\t%d" % (protocols >> 8),
            "force_https\t%d" % n.connector[0x18], "timeout_seconds\t%g" % seconds, "client_last_byte\t%d" % last,
            "pool_max_idle\t%#x" % settings]


def sites(image):
    """All direct calls of the two builders, their owners, and the None store in each owner."""
    text = image.named[".text"]
    code = image.blob[text["offset"]:text["offset"] + text["size"]]
    found = {BUILD: [], TLS_BUILD: []}
    for hit in re.finditer(b"\xe8", code):
        at = hit.start()
        if at + 5 <= len(code):
            va = text["address"] + at
            target = va + 5 + struct.unpack_from("<i", code, at + 1)[0]
            if target in found:
                found[target].append(va)
    for target in found:
        if target in image.relative().values():
            raise X.EvidenceError("%#x is also reached through a pointer" % target)
    rows = ["function\tnone_store\ttls_build\tclient_build"]
    owners = {target: {image.fde(va)[0]: va for va in calls} for target, calls in found.items()}
    for target, calls in found.items():
        if sorted(owners[target]) != sorted(SITES) or len(calls) != len(SITES):
            raise X.EvidenceError("callers of %#x: %s" % (target, [hex(va) for va in calls]))
    for function, store in SITES.items():
        at = image.offset(store)
        if image.blob[at:at + 8] != NONE or image.fde(store)[0] != function:
            raise X.EvidenceError("store at %#x" % store)
        rows.append("%#x\t%#x\t%#x\t%#x" % (function, store, owners[TLS_BUILD][function], owners[BUILD][function]))
    return rows


def override_texts(image):
    """Template and (value, format function) arguments of the two texts about an override."""
    rows = ["text\ttemplate\targument\tvalue\tformat"]
    stack, object_at = X.STACK_TOP - 0x4000, X.HEAP_BASE + 0x100
    for text, start, end, count, base in (("notice", 0x15AEC3E, 0x15AEC96, 2, 0x190),
                                          ("panic", 0x2E7D3E7, 0x2E7D44B, 3, 0xB0)):
        m = X.Machine(image)
        m.memory.reset()
        m.regs = [X.POISON] * 16
        m.regs[X.RSP], m.regs[X.R14] = stack, object_at
        m.memory.write(stack + 0x188, 8, object_at)      # &config.url_to_socket_addr (0x2e7c175)
        m.memory.put_bytes(object_at + 0x28, b"ADDR" * 8)
        pc = start
        while pc != end:
            pc = m.step(X.decode(m.read_code, pc))
        at = image.offset(m.regs[X.RDI])
        template = image.blob[at:image.blob.index(b"\0", at)]
        for index in range(count):
            value, function = struct.unpack("<2Q", m.memory.bytes_at(stack + base + 16 * index, 16))
            if m.memory.bytes_at(value, 32) == b"ADDR" * 8:
                value = "copy of remote+0x28"
            elif value == object_at:
                value = {"notice": "remote", "panic": "config+0x20"}[text]
            else:
                value = "stack+%#x" % (value - stack)
            rows.append("\t".join((text, template.decode("latin1").encode("unicode_escape").decode(), str(index), value,
                                   "%#x" % function)))
    return rows


def controls(image):
    base = [client(N.Native(image)), requests(N.Native(image))]
    out = []
    for name, va, old, new in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        at = image.offset(va)
        if image.blob[at:at + len(old)] != old:
            raise X.EvidenceError("%s: %s" % (name, image.blob[at:at + len(old)].hex()))
        patches = {va + i: b for i, b in enumerate(new)}
        rows = [client(N.Native(image, patches)), requests(N.Native(image, patches))]
        changed = [sum(a != b for a, b in zip(x, y)) for x, y in zip(base, rows)]
        if not sum(changed):
            raise X.EvidenceError("%s changed nothing" % name)
        out.append({"name": name, "va": "%#x" % va, "old": old.hex(), "new": new.hex(),
                    "client_rows": changed[0], "request_rows": changed[1]})
    return out


def functions(image, seen):
    rows = ["start\tend\tsha256\texecuted"]
    for va in sorted(N.REAL):
        start, end = image.exact_fde(va)
        at = image.offset(start)
        count = sum(start <= pc < end for pc in seen)
        if not count:
            raise X.EvidenceError("%#x never ran" % va)
        rows.append("%#x\t%#x\t%s\t%d" % (start, end, N.hashlib.sha256(image.blob[at:at + end - start]).hexdigest(),
                                         count))
    return rows


def main():
    image = N.load()
    n = N.Native(image)
    files = {"client.tsv": client(n), "requests.tsv": requests(n), "flows.tsv": flows(n), "sites.tsv": sites(image),
             "override_texts.tsv": override_texts(image)}
    files["functions.tsv"] = functions(image, n.m.seen)
    missing = [text for text in TEXTS if text.encode() not in image.blob]
    if missing:
        raise X.EvidenceError("absent: %s" % missing)
    write = "--write" in sys.argv
    if write or "--self-test" in sys.argv:
        files["controls.json"] = [json.dumps(controls(image), indent=1)]
    for name, lines in files.items():
        text = "\n".join(lines) + "\n"
        if write:
            (HERE / name).write_text(text, encoding="utf-8")
        elif (HERE / name).read_text(encoding="utf-8") != text:
            raise SystemExit("drift in " + name)
    print(X.SHA256)
    print("requests=%d flows=%d client_sites=%d functions=%d texts=%d%s" % (
        len(REQUESTS), len(FLOWS), len(SITES), len(N.REAL), len(TEXTS),
        " controls=%d" % len(CONTROLS) if "controls.json" in files else ""))


if __name__ == "__main__":
    main()
