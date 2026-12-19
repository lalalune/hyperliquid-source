"""Print direct callers of the four windows and the node sizes freed by the dying_next that 0x1c5b150 calls."""
import bisect, re, struct
import match
t = match.Target(); starts = sorted(t.fde); want = (0x1c5a1b0, 0x1c5b380, 0x1c5a210, 0x1c5b150)
for lo in range(0x1c00000, 0x1e00000, 0x10000):
    b = t.at(lo, 0x10004)
    for m in re.finditer(rb"[\xe8\xe9]", b):
        i = m.end()
        if i + 4 > len(b): continue
        d = lo + i + 4 + struct.unpack_from("<i", b, i)[0]
        if d in want:
            f = starts[bisect.bisect_right(starts, lo + i) - 1]
            print("callee %x  site %x  caller %x (%d B)%s" % (d, lo + i - 1, f, t.fde[f] - f, "  registered" if f in t.win else ""))
d = 0x2448aa0; print("dying_next %x node sizes %s" % (d, match.node_sizes(t.at(d, t.fde[d] - d))))
