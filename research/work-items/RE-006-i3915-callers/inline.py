"""Third DEX sweep. Equal extent, different inline tree loop, no coverage."""
import argparse
import json
import struct

from compare import (
    CLEANUP, COPY, FREE, GOT, GROW, HERE, OVERFLOW, RESUME, REV, SHA, UNWRAP,
    Node, build, check, frames_at, helper, locate, operands, place, reject, sha,
)
from spot import disassemble

A = 0x23FD480
N = 1745
# Compiler and node displacement fields are independent. Only the first
# displacement is at a different offset. The compiler output stays intact.
FIELDS = [
    (0x441, 0x431, 4, "extend_desugared", 0x233C470),
    (0x51C, 0x51C, 4, "do_reserve_and_handle", 0x231E050),
    (0x5C0, 0x5C0, 4, "6remove", 0x23CE3E0),
    (0x5E0, 0x5E0, 9, "_rjem_sdallocx", FREE),
    (0x614, 0x614, 9, "8grow_one", GROW),
    (0x632, 0x632, 9, "memcpy", COPY),
    (0x652, 0x652, 2, "anon.", 0x642FBC0),
    (0x658, 0x658, 9, "unwrap_failed", UNWRAP),
    (0x661, 0x661, 2, "anon.", 0x643A6C0),
    (0x667, 0x667, 9, "panic_const_add_overflow", OVERFLOW),
    (0x670, 0x670, 2, "anon.", 0x642E318),
    (0x676, 0x676, 9, "unwrap_failed", UNWRAP),
    (0x688, 0x688, 4, "record..Record$GT", 0x2429FD0),
    (0x690, 0x690, 9, "panic_in_cleanup", CLEANUP),
    (0x6C3, 0x6C3, 9, "_rjem_sdallocx", FREE),
    (0x6CB, 0x6CB, 4, "_Unwind_Resume", RESUME),
]


def inspect(raw, col):
    instructions = disassemble(raw, A)
    sites = [(addr+n-4-A, m) for addr, n, m, op in instructions if m == "call" or "rip" in op]
    check(sites == [(field[col], "lea" if field[2] == 2 else "call") for field in FIELDS],
          "calls and locations")
    for field in FIELDS:
        off = field[col]
        check(A+off+4+struct.unpack_from("<i", raw, off)[0] == field[-1], "operand")
    return len(instructions)


def delta(u, v):
    check(len(u) == len(v) == N, "equal complete extents")
    return [k for k in range(N) if u[k] != v[k]]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    opt = p.parse_args()
    print("RE-006 #3915", SHA, REV, "python3 -B inline.py", "--write" if opt.write else "(check mode)")
    node = Node()
    built = build("inline_tree", True)
    check(build("inline_tree", False) == built, "inconsistent Rust builds")
    raw, rows, frames, info = built
    print("two clean builds agree", len(raw), sha(raw))
    target = node.body(A)
    layout = [(off, k, token, dest) for off, _, k, token, dest in FIELDS]
    linked = place(A, N, raw, rows, layout)
    n_src, n_node = inspect(linked, 0), inspect(target, 1)
    raw_delta, placed_delta = delta(raw, target), delta(linked, target)
    check(placed_delta and (n_src, n_node) == (397, 398), "review changed codegen")
    reject(frames_at, node, node.frames[A], frames)
    for local, remote, *_ in FIELDS:
        for off, data, col in [(local, linked, 0), (remote, target, 1)]:
            bad = bytearray(data)
            bad[off] ^= 1
            reject(inspect, bytes(bad), col)
    references = [(0x2BF9660, 0x2BF97FB, A), (0x2BF9660, 0x2BF9831, 0x2419810),
                  (0x233C470, 0x233C503, 0x2389D20), (0x233C470, 0x233C60F, 0x231E050),
                  (0x231E050, 0x231E0AF, 0x231DC90)]
    locations, helpers = [], []
    for off, site, k, token, dst in FIELDS:
        if k == 2:
            locations.append(locate(node, dst, info[off]))
        if k == 4 and dst != RESUME:
            references.append((A, A+site-1, dst))
        if k != 2 and off in info:
            helpers.append(helper(node, GOT.get(dst, dst), token, info[off]))
    check(sum(bool(h.get("placed")) for h in helpers) == 3, "selector, reserve, growth")
    data = dict(target=SHA, base=REV, start=A, end=A+N, target_sha256=sha(target),
                compiler_sha256=sha(raw), compiler_body=raw.hex(), relocations=operands(rows),
                target_offsets=[r[1] for r in FIELDS], destinations=[r[4] for r in FIELDS],
                raw_differences=raw_delta, placed_differences=placed_delta, placed_sha256=sha(linked),
                placed_instructions=n_src, target_instructions=n_node, target_frame=node.frames[A],
                compiler_unwind=[x.hex() for x in frames], unwind_equal=False,
                locations=locations, direct=[node.edge(*e) for e in references], helpers=helpers,
                wrong_operands=2*len(FIELDS))
    payload = (json.dumps(data, indent=1, sort_keys=True)+"\n").encode()
    path = HERE/"inline.json"
    if opt.write:
        path.write_bytes(payload)
    check(payload == path.read_bytes(), "inline evidence changed")
    print(hex(A), n_src, "/", n_node, "instructions,", len(raw_delta), "raw differences,",
          len(placed_delta), "placed differences,", 2*len(FIELDS), "controls, unwind differs, no registration")


if __name__ == "__main__":
    main()
