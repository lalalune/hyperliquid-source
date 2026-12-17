#!/usr/bin/env python3
"""Independent model of the ring arm shared by the #115 tracker map visitors.

`native_indices` replays the dispatch block of each visitor with 64-bit
wrapping arithmetic. `visit_indices` is the host-boundary model the Rust
helper implements: the native order where every read stays inside the
backing without repeating a slot, otherwise None. verify.py checks that the
two agree on that domain and that every rejected layout really leaves the
backing or repeats a slot. Pure Python; run alone it prints the oracle.
"""

MASK = (1 << 64) - 1
TREE_TAG = 1 << 63


def native_spans(cap, head, length):
    """Two half-open index spans, as stored to [rsp+0x48..0x68) by the visitor."""
    if length == 0:  # test r8, r8; je -> xor ecx, ecx; xor ebx, ebx; xor edx, edx
        return (0, 0), (0, 0)
    first = (head - (cap if head >= cap else 0)) & MASK  # cmp; cmovae; sub
    room = (cap - first) & MASK  # mov rax, rbx; sub rax, rcx
    if length > room:  # mov rdx, r8; sub rdx, rax; ja (unsigned)
        return (first, cap), (0, (length - room) & MASK)
    return (first, (first + length) & MASK), (0, 0)  # lea rbx, [rcx + r8]; xor edx, edx


def native_indices(cap, head, length):
    """Slots in the order the loop reads them: the first span, then the second.
    The loop advances a cursor until it equals the span end (a pointer compare),
    so a span reads (end - start) mod 2**64 slots, wrapping the slot index."""
    out = []
    for start, end in native_spans(cap, head, length):
        count = (end - start) & MASK
        assert count <= 64, "outside the replayed domain"
        out += [(start + j) & MASK for j in range(count)]
    return out


def visit_indices(cap, head, length):
    if length == 0:
        return []
    if length > cap:
        return None
    first = head - cap if head >= cap else head
    if first > cap:
        return None
    return [(first + i) % cap for i in range(length)]


def cases(max_cap=4):
    heads = lambda cap: sorted(set(range(2 * cap + 3)) | {MASK, MASK - cap})
    for cap in range(max_cap + 1):
        for head in heads(cap):
            for length in range(cap + 3):
                yield cap, head, length


def oracle_lines():
    lines = []
    for cap, head, length in cases():
        order = visit_indices(cap, head, length)
        text = "reject" if order is None else (",".join(map(str, order)) or "-")
        lines.append(f"ring\t{cap}\t{head}\t{length}\t{text}")
    return lines


if __name__ == "__main__":
    print("\n".join(oracle_lines()))
