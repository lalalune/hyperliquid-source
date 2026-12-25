"""Tests for tools/fragmented_tombstone_iterator_115.py.

Run from the repository root:
    python3 tests/test_fragmented_tombstone_iterator_115.py

The binary-search helpers and the seek/scan flows are cross-checked
against independent linear-scan references on seeded random inputs.
"""

import random
import sys

sys.path.insert(0, "tools")
import fragmented_tombstone_iterator_115 as m

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("FAIL: " + label)


def make_list(specs, seqs, keys=None):
    """specs: [(start, end, begin, end), ...]; seqs: the seq array;
    keys: the key array (defaults to one b'k%02d' entry per seq)."""
    frags = [m.Fragment(s, e, b, en) for (s, e, b, en) in specs]
    if keys is None:
        keys = [b"k%02d" % i for i in range(len(seqs))]
    return m.FragmentList(frags, seqs, keys)


def ref_first_seq_le(seqs, read_seq, begin, end):
    for i in range(begin, end):
        if seqs[i] <= read_seq:
            return i
    return end


def ref_first_frag_end_gt(frags, key, cmp):
    for i, f in enumerate(frags):
        if cmp(key, f.end) < 0:
            return i
    return len(frags)


def ref_first_frag_start_gt(frags, key, cmp):
    for i, f in enumerate(frags):
        if cmp(key, f.start) < 0:
            return i
    return len(frags)


def ref_seek(fl, cmp, read_seq, arg6, key):
    """Independent linear-scan reference for seek(key): the covering
    fragment, the first seq <= read_seq, then the forward scan."""
    j = ref_first_frag_end_gt(fl.fragments, key, cmp)
    if j >= len(fl.fragments):
        return (None, len(fl.seqnums))
    frag = fl.fragments[j]
    s = ref_first_seq_le(fl.seqnums, read_seq, frag.seq_begin, frag.seq_end)
    pos = (j, s)
    while True:
        f, s = pos
        if f is None:
            return pos
        frag = fl.fragments[f]
        if s == frag.seq_end:
            if f + 1 >= len(fl.fragments):
                return (None, len(fl.seqnums))
            f += 1
            frag = fl.fragments[f]
            s = ref_first_seq_le(fl.seqnums, read_seq, frag.seq_begin, frag.seq_end)
            pos = (f, s)
            continue
        if fl.seqnums[s] >= arg6:
            return pos
        if f + 1 >= len(fl.fragments):
            return (None, len(fl.seqnums))
        f += 1
        frag = fl.fragments[f]
        s = ref_first_seq_le(fl.seqnums, read_seq, frag.seq_begin, frag.seq_end)
        pos = (f, s)


def ref_seek_for_prev(fl, cmp, read_seq, arg6, key):
    j = ref_first_frag_start_gt(fl.fragments, key, cmp)
    if len(fl.fragments) == 0:
        return (None, len(fl.seqnums))
    if j == 0:
        return (None, len(fl.seqnums))
    f = j - 1
    frag = fl.fragments[f]
    s = ref_first_seq_le(fl.seqnums, read_seq, frag.seq_begin, frag.seq_end)
    pos = (f, s)
    while True:
        f, s = pos
        if f is None:
            return pos
        frag = fl.fragments[f]
        if s == frag.seq_end:
            if f == 0:
                return (None, len(fl.seqnums))
            f -= 1
            frag = fl.fragments[f]
            s = ref_first_seq_le(fl.seqnums, read_seq, frag.seq_begin, frag.seq_end)
            pos = (f, s)
            continue
        if fl.seqnums[s] >= arg6:
            return pos
        if f == 0:
            return (None, len(fl.seqnums))
        f -= 1
        frag = fl.fragments[f]
        s = ref_first_seq_le(fl.seqnums, read_seq, frag.seq_begin, frag.seq_end)
        pos = (f, s)


def main():
    bw = m.BytewiseComparator()
    rv = m.ReverseBytewiseComparator()
    ts = m.TimestampedComparator()

    # -- memcmp / reverse ordering --------------------------------------
    check(m.memcmp(b"a", b"b") < 0, "memcmp a<b")
    check(m.memcmp(b"b", b"a") > 0, "memcmp b>a")
    check(m.memcmp(b"ab", b"ab") == 0, "memcmp equal")
    check(m.memcmp(b"ab", b"abc") < 0, "memcmp prefix shorter is smaller")
    check(m.memcmp(b"abc", b"ab") > 0, "memcmp prefix longer is larger")
    check(m.memcmp(b"", b"a") < 0, "memcmp empty < non-empty")
    check(m.reverse_memcmp(b"a", b"b") > 0, "reverse a>b")
    check(m.reverse_memcmp(b"ab", b"abc") > 0, "reverse prefix longer is smaller")
    check(m.reverse_memcmp(b"abc", b"ab") < 0, "reverse prefix shorter is larger")
    check(m.reverse_memcmp(b"ab", b"ab") == 0, "reverse equal")

    # -- comparator slots -------------------------------------------------
    check(bw.compare_timestamp(b"x", b"y") == 0, "bytewise slot25 returns 0")
    check(rv.compare_timestamp(b"x", b"y") == 0, "reverse slot25 returns 0")
    check(ts.compare_timestamp(b"x", b"y") < 0, "timestamped slot25 orders")
    check(bw.compare_without_timestamp(b"a", b"b") < 0, "bytewise slot26 memcmp")
    check(rv.compare_without_timestamp(b"a", b"b") > 0, "reverse slot26 negated")
    check(ts.compare_without_timestamp(b"a", b"b") < 0, "timestamped slot26 memcmp")

    # -- fragment list validation -----------------------------------------
    fl = make_list([(b"a", b"c", 0, 2), (b"c", b"e", 2, 4)], [30, 20, 25, 15])
    check(len(fl.fragments) == 2, "list has 2 fragments")
    try:
        make_list([(b"a", b"c", 0, 2)], [10, 20])
        check(False, "ascending seqnums must fail validation")
    except AssertionError as e:
        check("descend" in str(e), "ascending seqnums raise")

    # -- descending-seqnum search vs linear scan --------------------------
    rng = random.Random(0x5F32900)
    for trial in range(20):
        n = rng.randrange(0, 12)
        seqs = sorted((rng.randrange(0, 100) for _ in range(n)), reverse=True)
        fl2 = make_list([], seqs) if n == 0 else make_list(
            [(b"a", b"z", 0, n)], seqs)
        it = m.FragmentedRangeTombstoneIterator(fl2, bw, read_seq=0)
        read = rng.randrange(0, 110)
        it.read_seq = read
        got = it._first_seq_le(0, n)
        want = ref_first_seq_le(seqs, read, 0, n)
        check(got == want, "first_seq_le trial %d (read %d)" % (trial, read))
    it = m.FragmentedRangeTombstoneIterator(
        make_list([(b"a", b"z", 0, 3)], [50, 40, 30]), bw, 40)
    check(it._first_seq_le(0, 3) == 1, "first_seq_le exact match")
    check(it._first_seq_le(0, 0) == 0, "first_seq_le empty range")
    it.read_seq = 100
    check(it._first_seq_le(0, 3) == 0, "first_seq_le all below read")
    it.read_seq = 10
    check(it._first_seq_le(0, 3) == 3, "first_seq_le all above read")

    # -- fragment binary searches vs linear scan --------------------------
    for trial in range(20):
        nfrag = rng.randrange(1, 6)
        starts = sorted(rng.sample([b"a", b"b", b"c", b"d", b"e", b"f"], nfrag))
        specs = []
        seqs = []
        for i, s in enumerate(starts):
            e = chr(ord(s.decode()) + 1).encode()
            n = rng.randrange(1, 4)
            base = len(seqs)
            seqs.extend(sorted((rng.randrange(0, 100) for _ in range(n)), reverse=True))
            specs.append((s, e, base, base + n))
        fl3 = make_list(specs, seqs)
        it3 = m.FragmentedRangeTombstoneIterator(fl3, bw, 50)
        key = bytes([rng.randrange(ord("a"), ord("g"))])
        check(it3._first_frag_end_gt(key) == ref_first_frag_end_gt(
            fl3.fragments, key, bw.compare_without_timestamp),
            "first_frag_end_gt trial %d" % trial)
        check(it3._first_frag_start_gt(key) == ref_first_frag_start_gt(
            fl3.fragments, key, bw.compare_without_timestamp),
            "first_frag_start_gt trial %d" % trial)

    # -- the upper-bound clamp ---------------------------------------------
    # The binary's search goes left when the comparison is <= 0 and
    # right when it is > 0, so it assumes the key array is sorted
    # with the comparison decreasing in the entry index: the tests
    # use descending keys, and consumed is the first index whose
    # comparison is <= 0.
    fl4 = make_list([(b"a", b"z", 0, 3)], [50, 40, 30],
                    keys=[b"o", b"p", b"m"])
    it4 = m.FragmentedRangeTombstoneIterator(fl4, bw, 100, upper_bound=b"z")
    it4.frag, it4.seq_idx = 0, 0
    it4._clamp(0)
    check(it4.seq_idx == 0, "builtin clamp is a no-op (slot25 returns 0)")
    it4b = m.FragmentedRangeTombstoneIterator(fl4, ts, 100, upper_bound=b"n")
    it4b.frag, it4b.seq_idx = 0, 0
    it4b._clamp(0)
    check(it4b.seq_idx == 2, "timestamped clamp cuts to the first key <= ub")
    it4c = m.FragmentedRangeTombstoneIterator(fl4, ts, 100, upper_bound=b"a")
    it4c.frag, it4c.seq_idx = 0, 2
    it4c._clamp(0)
    check(it4c.seq_idx == 3, "timestamped clamp with all keys > ub cuts to the range end")
    it4f = m.FragmentedRangeTombstoneIterator(fl4, ts, 100, upper_bound=b"z")
    it4f.frag, it4f.seq_idx = 0, 1
    it4f._clamp(0)
    check(it4f.seq_idx == 1, "timestamped clamp with all keys <= ub: consumed 0, no clamp")
    it4d = m.FragmentedRangeTombstoneIterator(fl4, ts, 100, upper_bound=None)
    it4d.frag, it4d.seq_idx = 0, 0
    it4d._clamp(0)
    check(it4d.seq_idx == 0, "null upper bound: no clamp")
    it4e = m.FragmentedRangeTombstoneIterator(fl4, ts, 100, upper_bound=b"")
    it4e.frag, it4e.seq_idx = 0, 0
    it4e._clamp(0)
    check(it4e.seq_idx == 0, "empty upper bound: no clamp")
    # Randomized cross-check: on descending key arrays the binary
    # search returns the first index whose comparison is <= 0.
    for trial in range(15):
        n = rng.randrange(1, 8)
        keys = sorted((bytes([rng.randrange(ord("a"), ord("z") + 1)])
                       for _ in range(n)), reverse=True)
        seqs = sorted((rng.randrange(0, 100) for _ in range(n)), reverse=True)
        flr = make_list([(b"a", b"z", 0, n)], seqs, keys=keys)
        ub = bytes([rng.randrange(ord("a"), ord("z") + 1)])
        itr = m.FragmentedRangeTombstoneIterator(flr, ts, 100, upper_bound=ub)
        start = rng.randrange(0, n)
        itr.frag, itr.seq_idx = 0, start
        itr._clamp(0)
        first_le = next((i for i, k in enumerate(keys)
                         if m.memcmp(k, ub) <= 0), n)
        want = first_le if start < first_le else start
        check(itr.seq_idx == want,
              "clamp trial %d keys=%r ub=%r start=%d" % (trial, keys, ub, start))

    # -- seek_to_covering_tombstone -----------------------------------------
    it5 = m.FragmentedRangeTombstoneIterator(
        make_list([], []), bw, 50)
    it5.seek_to_covering_tombstone(b"a")
    check(it5.frag is None and it5.seq_idx == 0, "covering on empty list is (end, seq_end)")
    fl5 = make_list([(b"b", b"d", 0, 2), (b"d", b"f", 2, 3)], [30, 20, 25])
    it5 = m.FragmentedRangeTombstoneIterator(fl5, bw, 25)
    it5.seek_to_covering_tombstone(b"c")
    check((it5.frag, it5.seq_idx) == (0, 1), "covering finds first frag with end>key and first seq<=read")
    it5.seek_to_covering_tombstone(b"z")
    check(it5.frag is None and it5.seq_idx == 3, "covering past the last frag is the end")
    it5.seek_to_covering_tombstone(b"a")
    check((it5.frag, it5.seq_idx) == (0, 1), "covering before the first frag is frag 0, first seq<=read")
    it5b = m.FragmentedRangeTombstoneIterator(fl5, bw, 5)
    it5b.seek_to_covering_tombstone(b"c")
    check((it5b.frag, it5b.seq_idx) == (0, 2), "all seqs above read -> range end")

    # -- seek_for_prev_to_covering_tombstone ---------------------------------
    it6 = m.FragmentedRangeTombstoneIterator(fl5, bw, 25)
    it6.seek_for_prev_to_covering_tombstone(b"e")
    check((it6.frag, it6.seq_idx) == (1, 2), "seekforprev lands on the last frag starting <= key")
    it6.seek_for_prev_to_covering_tombstone(b"a")
    check(it6.frag is None and it6.seq_idx == 3, "seekforprev with no covering frag is (end, seq_end)")
    check((it6.shadow_frag, it6.shadow_seq_idx) == (None, 3),
          "seekforprev with no covering frag also updates shadow (+0x98/+0xa0)")
    # After seek_for_prev_to_covering_tombstone hits the end position,
    # prev() steps from seq_end to the last seqnum (it would stay invalid
    # if seq_idx were erroneously 0).
    it6.prev()
    check((it6.frag, it6.seq_idx) == (1, 2),
          "prev() after seekforprev miss steps to last fragment's last seqnum")
    it6b = m.FragmentedRangeTombstoneIterator(make_list([], []), bw, 25)
    it6b.seek_for_prev_to_covering_tombstone(b"a")
    check(it6b.frag is None and it6b.seq_idx == 0, "seekforprev on empty list is (end, seq_end=0)")

    # -- seek / seek_for_prev vs the linear reference -------------------------
    for trial in range(30):
        nfrag = rng.randrange(1, 6)
        starts = sorted(rng.sample([b"a", b"b", b"c", b"d", b"e", b"f"], nfrag))
        specs, seqs = [], []
        for s in starts:
            e = chr(ord(s.decode()) + 1).encode()
            n = rng.randrange(1, 4)
            base = len(seqs)
            seqs.extend(sorted((rng.randrange(0, 100) for _ in range(n)), reverse=True))
            specs.append((s, e, base, base + n))
        flr = make_list(specs, seqs)
        read = rng.randrange(0, 110)
        arg6 = rng.randrange(0, 110)
        key = bytes([rng.randrange(ord("a"), ord("g"))])
        itr = m.FragmentedRangeTombstoneIterator(flr, bw, read, arg6=arg6)
        itr.seek(key)
        want = ref_seek(flr, bw.compare_without_timestamp, read, arg6, key)
        check((itr.frag, itr.seq_idx) == want,
              "seek trial %d key=%r read=%d arg6=%d" % (trial, key, read, arg6))
        itr2 = m.FragmentedRangeTombstoneIterator(flr, bw, read, arg6=arg6)
        itr2.seek_for_prev(key)
        want2 = ref_seek_for_prev(flr, bw.compare_without_timestamp, read, arg6, key)
        check((itr2.frag, itr2.seq_idx) == want2,
              "seek_for_prev trial %d key=%r read=%d arg6=%d" % (trial, key, read, arg6))

    # -- scan visibility (arg6) ------------------------------------------------
    fl6 = make_list([(b"a", b"c", 0, 2), (b"c", b"e", 2, 4)], [30, 20, 25, 15])
    it7 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=25)
    it7.frag, it7.seq_idx = 0, 1  # seq 20 < arg6 25: not visible
    it7.scan_forward_to_visible_tombstone()
    check((it7.frag, it7.seq_idx) == (1, 2), "scan forward skips seq < arg6")
    it7b = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=20)
    it7b.frag, it7b.seq_idx = 0, 1  # seq 20 >= arg6 20: visible
    it7b.scan_forward_to_visible_tombstone()
    check((it7b.frag, it7b.seq_idx) == (0, 1), "scan forward stops at seq >= arg6")
    it7c = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=100)
    it7c.frag, it7c.seq_idx = 0, 0
    it7c.scan_forward_to_visible_tombstone()
    check(it7c.frag is None, "scan forward past the end when nothing is visible")
    it7d = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=25)
    it7d.frag, it7d.seq_idx = 1, 3  # seq 15 < 25: step back
    it7d.scan_backward_to_visible_tombstone()
    check((it7d.frag, it7d.seq_idx) == (0, 0), "scan backward skips seq < arg6")
    it7e = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=15)
    it7e.frag, it7e.seq_idx = 1, 3
    it7e.scan_backward_to_visible_tombstone()
    check((it7e.frag, it7e.seq_idx) == (1, 3), "scan backward stops at seq >= arg6")

    # -- seek_to_top_first / last, top_next / top_prev -------------------------
    it8 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it8.seek_to_top_first()
    check((it8.frag, it8.seq_idx) == (0, 0), "seek_to_top_first lands on frag 0")
    it8.top_next()
    check((it8.frag, it8.seq_idx) == (1, 2), "top_next advances one fragment")
    it8.top_next()
    check(it8.frag is None, "top_next at the last fragment reaches the end")
    it8b = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it8b.seek_to_top_last()
    check((it8b.frag, it8b.seq_idx) == (1, 2), "seek_to_top_last lands on the last frag")
    it8b.top_prev()
    check((it8b.frag, it8b.seq_idx) == (0, 0), "top_prev steps back one fragment")
    it8b.top_prev()
    check(it8b.frag is None and it8b.seq_idx == 4, "top_prev at the first frag is (end, seq_end)")
    check((it8b.shadow_frag, it8b.shadow_seq_idx) == (None, 4),
          "top_prev at the first frag updates shadow (+0x98/+0xa0)")
    it8b.prev()
    check((it8b.frag, it8b.seq_idx) == (1, 3),
          "prev() after top_prev past first frag steps to last seqnum")
    # 0x5f32740 compares frag with frag_begin only: from the end position
    # TopPrev lands on the last fragment, as SeekToTopLast does.
    it8e = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it8e.seek_to_top_last()
    last = (it8e.frag, it8e.seq_idx)
    it8e.top_next()
    check(not it8e.valid(), "top_next leaves the last fragment")
    it8e.top_prev()
    check(it8e.valid() and (it8e.frag, it8e.seq_idx) == last,
          "top_prev from the end returns to the last fragment")
    it8f = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=28)
    it8f.top_prev()
    check((it8f.frag, it8f.seq_idx) == (0, 0),
          "top_prev from the end scans back past an invisible last fragment")
    # An empty list has frag_end == frag_begin: the je at 0x5f32743 stores
    # (frag_end, seq_end) to the position and the shadow (0x5f327e8).
    it8g = m.FragmentedRangeTombstoneIterator(make_list([], []), bw, 100)
    it8g.shadow_frag, it8g.shadow_seq_idx = 7, 7
    it8g.top_prev()
    check((it8g.frag, it8g.seq_idx) == (None, 0)
          and (it8g.shadow_frag, it8g.shadow_seq_idx) == (None, 0),
          "top_prev on an empty list stores the end and syncs the shadow")
    # End-position shadow sync on scan_forward / scan_backward / seek_to_top_first / seek_to_top_last / seek / seek_for_prev.
    it8s = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=100)
    it8s.seek_to_first()
    it8s.key()  # populates shadow = (0, 0)
    it8s.scan_forward_to_visible_tombstone()
    check((it8s.frag, it8s.seq_idx) == (None, 4)
          and (it8s.shadow_frag, it8s.shadow_seq_idx) == (None, 4),
          "scan_forward past end syncs shadow (+0x98/+0xa0)")
    it8sb = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=100)
    it8sb.seek_to_last()
    it8sb.key()  # populates shadow = (1, 3)
    it8sb.scan_backward_to_visible_tombstone()
    check((it8sb.frag, it8sb.seq_idx) == (None, 4)
          and (it8sb.shadow_frag, it8sb.shadow_seq_idx) == (None, 4),
          "scan_backward past start syncs shadow (+0x98/+0xa0)")
    # seek_to_covering_tombstone past end does NOT update shadow (0x5f31858).
    it8c_cov = m.FragmentedRangeTombstoneIterator(fl6, bw, 100)
    it8c_cov.seek_to_first()
    it8c_cov.key()
    it8c_cov.seek_to_covering_tombstone(b"z")
    check((it8c_cov.frag, it8c_cov.seq_idx) == (None, 4)
          and (it8c_cov.shadow_frag, it8c_cov.shadow_seq_idx) == (0, 0),
          "seek_to_covering_tombstone past end leaves shadow untouched")
    it8c = m.FragmentedRangeTombstoneIterator(make_list([], []), bw, 100)
    it8c.seek_to_top_first()
    check(it8c.frag is None, "seek_to_top_first on empty list is the end")
    it8c.seek_to_top_last()
    check(it8c.frag is None, "seek_to_top_last on empty list is the end")

    # -- next / prev -------------------------------------------------------------
    it9 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it9.seek_to_first()
    check((it9.frag, it9.seq_idx) == (0, 0), "seek_to_first is (frag 0, seq base)")
    it9.next()
    check((it9.frag, it9.seq_idx) == (0, 1), "next steps within the fragment")
    it9.next()
    check((it9.frag, it9.seq_idx) == (1, 2), "next crosses the fragment boundary")
    it9.next()
    check((it9.frag, it9.seq_idx) == (1, 3), "next steps within the last fragment")
    it9.next()
    check(it9.frag is None and it9.seq_idx == 4, "next past the last seq reaches the end")
    it9.prev()
    check((it9.frag, it9.seq_idx) == (1, 3), "prev from the end returns to the last seq")
    it9.prev()
    check((it9.frag, it9.seq_idx) == (1, 2), "prev steps within the fragment")
    it9.prev()
    check((it9.frag, it9.seq_idx) == (0, 1), "prev crosses back over the boundary")
    it9.prev()
    it9.prev()
    check(it9.frag is None and it9.seq_idx == 4, "prev at the array base is (end, seq_end)")
    it9b = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it9b.seek_to_last()
    check((it9b.frag, it9b.seq_idx) == (1, 3), "seek_to_last is the last seqnum")

    # -- key() / value() / slot11 / status / next_and_get_result -------------------
    it10 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    check(it10.key() == b"", "key() on a fresh iterator is empty")
    it10.seek_to_first()
    k = it10.key()
    check(k == b"a" + m.pack_sequence_and_type(30, 0x0F), "key() is start key + (seq<<8|0x0f)")
    check(it10.key() == k, "key() returns the cached key on repeat")
    check(it10.value() == b"c", "value() is the fragment end key")
    check(it10.slot11_user_key() == b"a", "slot11 is key() minus the 8-byte trailer")
    check(it10.status() == "OK", "status() is OK")
    it10.next()
    k2 = it10.key()
    check(k2 == b"a" + m.pack_sequence_and_type(20, 0x0F), "key() rebuilds after Next (shadow stale)")
    it10.seek(b"z")
    check(it10.key() == k2, "key() at the end returns the stale cached key")
    it11 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it11.seek_to_first()
    res = it11.next_and_get_result()
    check(res["valid"] is True, "next_and_get_result is valid after one Next")
    check(res["key"] == b"a" + m.pack_sequence_and_type(20, 0x0F), "next_and_get_result returns the next key")
    check(res["extra_u16"] == 0, "next_and_get_result stores u16 0 at +0x10")
    it11b = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, arg6=0)
    it11b.seek_to_last()
    res2 = it11b.next_and_get_result()
    check(res2["valid"] is False and res2["key"] is None, "next_and_get_result past the end is invalid")
    check(res2["extra_u16"] is None,
          "an invalid result skips the u16 store (je 0x5df7d01 over 0x5df7d17)")

    # -- max_covering_tombstone_seqnum ----------------------------------------------
    it12 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100)
    check(it12.max_covering_tombstone_seqnum(b"b") == 30, "maxseq returns the covering seqnum")
    it12b = m.FragmentedRangeTombstoneIterator(fl6, bw, 25)
    check(it12b.max_covering_tombstone_seqnum(b"z") == 0, "maxseq past the last frag is 0")
    it12c = m.FragmentedRangeTombstoneIterator(fl6, bw, 5)
    check(it12c.max_covering_tombstone_seqnum(b"b") == 0, "maxseq with all seqs above read is 0")
    fl_gap = make_list([(b"d", b"f", 0, 1)], [30])
    it12d = m.FragmentedRangeTombstoneIterator(fl_gap, bw, 100)
    check(it12d.max_covering_tombstone_seqnum(b"a") == 0, "maxseq with frag start > key is 0")
    check(it12d.max_covering_tombstone_seqnum(b"e") == 30, "maxseq inside the frag returns the seqnum")

    # -- destructor ------------------------------------------------------------------
    cache = m.SharedPtr("cache")
    cache.use = 2
    second = m.SharedPtr("second")
    it13 = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, cache_ptr=cache, second_ptr=second)
    it13.seek_to_first()
    it13.key()  # short key: inline buffer
    trace = it13.destroy()
    check(trace == ["reset_vtable", "decrement('cache' -> 1)",
                    "dispose('second')", "destroy_control('second')",
                    "reset_base_vtable", "cleanable_do_cleanup"],
          "D1 trace: cache decremented, second fast-path disposed+destroyed, no delete")
    check(cache.use == 1 and cache.weak == 1 and not cache.disposed
          and second.use == 0 and second.weak == 0
          and second.disposed and second.control_destroyed,
          "D1 shared_ptr counts and fast-path zeroing")
    # Cold path (0x5f32a57..0x5f32a8e -> 0x5d35070): use=1 with weak=2
    # disposes the object and decrements weak to 1 without destroying control.
    weak_held = m.SharedPtr("weak_held", use=1, weak=2)
    it13w = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, cache_ptr=weak_held)
    trace_w = it13w.destroy()
    check(trace_w == ["reset_vtable", "dispose('weak_held')",
                      "reset_base_vtable", "cleanable_do_cleanup"],
          "D1 cold path with weak=2 disposes without destroying control block")
    check(weak_held.use == 0 and weak_held.weak == 1
          and weak_held.disposed and not weak_held.control_destroyed,
          "D1 cold path leaves weak=1 and control_destroyed=False")
    # 0x5d3507b -> 0x5d3508a: cold path reloads weak_count after _M_dispose.
    def _drop_self_weak(sp):
        sp.weak -= 1
    self_weak = m.SharedPtr("self_weak", use=1, weak=2, on_dispose=_drop_self_weak)
    it13sw = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, cache_ptr=self_weak)
    trace_sw = it13sw.destroy()
    check(trace_sw == ["reset_vtable", "dispose('self_weak')", "destroy_control('self_weak')",
                       "reset_base_vtable", "cleanable_do_cleanup"],
          "D1 cold path reloads weak_count after _M_dispose and destroys control")
    check(self_weak.use == 0 and self_weak.weak == 0
          and self_weak.disposed and self_weak.control_destroyed,
          "D1 cold path post-dispose self-weak drop reaches (0, 0)")
    # 32-bit dword wrap on use=0: lea -1(%rax),%edx wraps to 0xffffffff without dispose.
    zero_use = m.SharedPtr("zero_use", use=0, weak=1)
    it13z = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, cache_ptr=zero_use)
    trace_z = it13z.destroy()
    check(zero_use.use == 0xFFFFFFFF and zero_use.weak == 1
          and not zero_use.disposed and not zero_use.control_destroyed,
          "D1 32-bit use_count wraps 0 -> 0xffffffff without disposing")
    it13b = m.FragmentedRangeTombstoneIterator(fl6, bw, 100, cache_ptr=m.SharedPtr("c2"))
    it13b.seek_to_first()
    trace_b = it13b.destroy(delete_self=True)
    check(trace_b[-1] == "operator_delete_this_0xc8", "D0 ends with operator delete(this, 0xc8)")
    check("free_key_cache_heap" not in trace_b, "short cached key stays inline")
    long_fl = make_list([(b"a" * 20, b"z" * 20, 0, 1)], [30])
    it13c = m.FragmentedRangeTombstoneIterator(long_fl, bw, 100)
    it13c.seek_to_first()
    it13c.key()
    check(it13c.key_cache_is_heap(), "a 20-byte start key makes the cache heap-allocated")
    trace_c = it13c.destroy()
    check("free_key_cache_heap" in trace_c, "D1 frees the heap key cache")
    # key() clears only the size (0x5eba9e0) and first byte (0x5eba9f4), so a
    # short key rebuilt after a long one still lives in the heap buffer, and
    # the destructor frees on data pointer != inline buffer (0x5f32a39).
    mixed_fl = make_list([(b"a" * 20, b"b", 0, 1), (b"c", b"d", 1, 2)], [30, 20])
    for delete_self in (False, True):
        it13d = m.FragmentedRangeTombstoneIterator(mixed_fl, bw, 100)
        it13d.seek_to_first()
        it13d.key()
        it13d.next()
        check(len(it13d.key()) == 9, "the second cached key fits the inline buffer")
        check(it13d.key_cache_is_heap(), "a shorter key keeps the heap buffer")
        check("free_key_cache_heap" in it13d.destroy(delete_self=delete_self),
              "the destructor frees the retained heap buffer")
    it13e = m.FragmentedRangeTombstoneIterator(mixed_fl, bw, 100)
    it13e.seek_to_last()
    it13e.key()
    check("free_key_cache_heap" not in it13e.destroy(),
          "a cache that only held a short key is never freed")

    # -- null-qword pointer spellings ----------------------------------------------
    for cache in (False, True):
        for null in (None, 0, 1 << 64):
            try:
                m.FragmentedRangeTombstoneIterator(null, bw, 100, from_cache=cache)
            except ValueError as error:
                check("fragment list" in str(error), "null list rejected before bounds")
            else:
                check(False, "constructor needs a list to load both bounds")

        for bound in (None, 0, 1 << 64, b"", b"m"):
            itb = m.FragmentedRangeTombstoneIterator(
                fl6, bw, 100, upper_bound=bound, from_cache=cache)
            expected = None if cache and bound != b"m" else bound
            check(itb.upper_bound == expected, "only cache normalizes empty bounds")
            pos = (None, len(fl6.seqnums))
            check((itb.frag, itb.seq_idx) == pos, "both constructors load (frag_end, seq_end)")
            check((itb.shadow_frag, itb.shadow_seq_idx) == pos, "initial shadow agrees")
    for null in (None, 0, 1 << 64):
        itv = m.FragmentedRangeTombstoneIterator(fl6, bw, 100)
        itv.seek_to_first()
        itv.frag_list = null
        check(itv.valid() is False,
              "null-qword frag_list is invalid even at a live frag")
        itu = m.FragmentedRangeTombstoneIterator(
            fl6, m.TimestampedComparator(), 100, upper_bound=null)
        itu.seek_to_covering_tombstone(b"b")
        check((itu.frag, itu.seq_idx) == (0, 0),
              "null-qword upper bound skips the clamp like None")
        itd = m.FragmentedRangeTombstoneIterator(
            fl6, bw, 100, cache_ptr=null, second_ptr=null)
        check(itd.destroy() == ["reset_vtable", "reset_base_vtable",
                                "cleanable_do_cleanup"],
              "null-qword cache/second shared_ptrs release nothing")

    # -- layout constants ---------------------------------------------------------------
    check(m.TYPE_RANGE_DELETION == 0x0F, "kTypeRangeDeletion is 0x0f")
    check(m.pack_sequence_and_type(0x1234, 0x0F) == bytes.fromhex("0f34120000000000"),
          "PackSequenceAndType is (seq<<8|type) little-endian")
    check(m.pack_sequence_and_type((1 << 56) + 0x1234, 0x0F)
          == bytes.fromhex("0f34120000000000"),
          "sequence bits above the packed 56-bit field wrap away")
    check(m.pack_sequence_and_type(0, 0x10F) == bytes.fromhex("0f00000000000000"),
          "type bits above the packed 8-bit field do not spill into seq")
    check(m.pack_sequence_and_type(-1, 0x0F) == bytes.fromhex("0fffffffffffffff"),
          "all-ones sequence fills the 56-bit field")

    # -- binary semantics regressions (0x5f2ee70, 0x5f32900, u64/i32) ------
    # 0x5f2ee70 seek_to_last sets seq_pos to seq_end - 1 (len(seqnums) - 1),
    # not frags[-1].seq_end - 1.
    fl_tail = make_list([(b"a", b"c", 0, 1)], [50, 40, 30])
    it_tail = m.FragmentedRangeTombstoneIterator(fl_tail, bw, 100)
    it_tail.seek_to_last()
    check((it_tail.frag, it_tail.seq_idx) == (0, 2),
          "seek_to_last sets seq_idx to len(seqnums) - 1 per 0x5f2ee78..0x5f2ee8a")
    # 0x5f2ee70..0x5f2ee91 has no empty-list branch: the paddq always steps
    # back one fragment and one seqnum, so the position differs from
    # frag_end and Valid() (0x5f2e903) is true. SeekToFirst (0x5f2e8d0)
    # loads frag_begin == frag_end and stays invalid.
    it_empty = m.FragmentedRangeTombstoneIterator(make_list([], []), bw, 100)
    it_empty.seek_to_last()
    check((it_empty.frag, it_empty.seq_idx) == (-1, -1) and it_empty.valid(),
          "seek_to_last on an empty list steps before the arrays")
    check((it_empty.shadow_frag, it_empty.shadow_seq_idx) == (None, 0),
          "seek_to_last leaves the shadow untouched")
    it_empty.seek_to_first()
    check((it_empty.frag, it_empty.seq_idx) == (None, 0)
          and not it_empty.valid(), "seek_to_first on an empty list is the end")

    # 0x5f32900 max_covering_tombstone_seqnum passes (frag.start, key) to
    # CompareWithoutTimestamp and tests signed 32-bit `test %eax,%eax; jg`.
    class RecordingComparator:
        timestamp_is_builtin = False

        def __init__(self, ret_override=None):
            self.calls = []
            self.ret_override = ret_override

        def compare_without_timestamp(self, a, b):
            self.calls.append((a, b))
            if self.ret_override is not None:
                return self.ret_override(a, b)
            return m.memcmp(a, b)

        def compare_timestamp(self, a, b):
            return 0x100000000  # low 32 bits == 0 (<= 0 in eax)

    rec = RecordingComparator()
    fl_max = make_list([(b"b", b"e", 0, 1)], [77])
    it_max = m.FragmentedRangeTombstoneIterator(fl_max, rec, 100)
    check(it_max.max_covering_tombstone_seqnum(b"c") == 77,
          "max_covering_tombstone_seqnum returns covering seq")
    check(rec.calls[-1] == (b"b", b"c"),
          "0x5f32992 passes (frag.start, key) to CompareWithoutTimestamp")

    # 32-bit signed eax truncation: 0x80000000 is negative in eax (< 0),
    # so jg is NOT taken in max_covering_tombstone_seqnum, while 0x100000000
    # has eax == 0 (<= 0) in _clamp.
    rec_i32 = RecordingComparator(
        ret_override=lambda a, b: 0x80000000 if a == b"b" and b == b"c" else m.memcmp(a, b)
    )
    it_i32 = m.FragmentedRangeTombstoneIterator(fl_max, rec_i32, 100)
    check(it_i32.max_covering_tombstone_seqnum(b"c") == 77,
          "0x5f3299e treats 0x80000000 as negative i32 (not > 0)")

    fl_cl = make_list([(b"a", b"z", 0, 2)], [50, 40], keys=[b"z", b"a"])
    it_cl = m.FragmentedRangeTombstoneIterator(fl_cl, rec, 100, upper_bound=b"m")
    it_cl.frag, it_cl.seq_idx = 0, 0
    it_cl._clamp(0)
    check(it_cl.seq_idx == 0,
          "0x5f31946 treats 0x100000000 as 0 (<= 0) in _clamp")

    # Unsigned 64-bit seqnum comparisons: read_seq=-1 wraps to UINT64_MAX
    # (matches all seqnums via jae), and arg6=-1 wraps to UINT64_MAX
    # (filters out smaller seqnums in scan_forward/scan_backward).
    fl_u64 = make_list([(b"a", b"c", 0, 2)], [(1 << 63) + 5, 42])
    it_u64 = m.FragmentedRangeTombstoneIterator(fl_u64, bw, read_seq=-1, arg6=0)
    it_u64.seek(b"b")
    check((it_u64.frag, it_u64.seq_idx) == (0, 0),
          "unsigned u64 read_seq=-1 (UINT64_MAX) >= 2**63+5 per 0x5f317d2")
    check(it_u64.max_covering_tombstone_seqnum(b"b") == (1 << 63) + 5,
          "max_covering_tombstone_seqnum returns u64 seqnum")
    it_u64_hi = m.FragmentedRangeTombstoneIterator(fl_u64, bw, read_seq=-1, arg6=-1)
    it_u64_hi.seek(b"b")
    check(not it_u64_hi.valid(),
          "unsigned u64 arg6=-1 (UINT64_MAX) rejects smaller seqnums per 0x5f31ccd")

    print("%d tests passed" % CHECKS[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
