"""Node #115 memtable iterator seek gate (0x5f08c40) model.

Validates the #94 seek-gate mapping (RE-001, window 0x5168610) against
node #115 under RE-014: same behavior shape, #115 addresses, layouts
and constants. Every rule below is pinned to the verbatim disassembly
in research/work-items/RE-014-memtable-iterator-seek-gate-115/.

Field layout of ``this`` (rbx): probe-table object at +0x28 (or null),
prefix-chain object at +0x30, comparator holder at +0x48, inner
iterator at +0x50, ready flag at +0x58. The target is a slice pointer
(ptr at +0x0, len at +0x8) whose last 8 bytes are the trailer.
"""

import numbers

KNOWN_FN = 0x5F06550
HASH_SEED = 0xBC9F1D34
MASK_CONST = 0x9E3779B97F4A7C13
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

PERF_LEVEL_GOT = 0x64ED2B0
KNOWN_FN_GOT = 0x64ED7B8
PERF_HELPER = 0x606DD10
TIMER_FACTORY = 0x5FE2680
TIMER_DESTROY = 0x5F05950
PROBE_HASH = 0x61C34A0
REFRESH = 0x5F08B00


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def probe_len(target_len, holder_plus_0x28):
    """Probe length: target_len - 8 (trailer) - holder+0x28.

    Both operands and the result are qwords (sub $0x8,%rax and
    sub 0x28(%rcx),%rax at 0x5f08d1c/0x5f08d20), so a short
    target wraps to a huge length instead of going negative,
    and spellings past 2**64 read as their low qword.
    """
    return ((_exact(target_len, "target_len") & MASK64) - 8
            - (_exact(holder_plus_0x28, "holder+0x28") & MASK64)) & MASK64


def chain_slice_lens(plen):
    """Four chain slices: plen, plen-8, plen-16, plen-24."""
    # Slice lengths are qwords (lea -0x8/-0x10(%rax) and
    # sub $0x18,%rax), wrapping below zero like the register.
    plen = _exact(plen, "plen") & MASK64
    return [(plen - step) & MASK64 for step in (0, 8, 16, 24)]


def probe_base(count, hash32):
    """Base word index: (count * hash32) >> 32.

    count is the table +0x0 dword (mov (%r12),%r8d at 0x5f08dda) and
    hash32 is zero-extended (mov %eax,%eax at 0x5f08dde) before the
    imul/shr at 0x5f08df6/0x5f08dfe, so both read at dword width.
    """
    return ((_exact(count, "count") & MASK32)
            * (_exact(hash32, "hash32") & MASK32)) >> 32


def mask_bits(h64):
    """Two-bit mask positions of a rotated hash value."""
    h64 = _exact(h64, "hash64") & MASK64
    return (h64 & 63, (h64 >> 6) & 63)


def ror12(h64):
    """Rotate a 64-bit value right by 12."""
    h64 = _exact(h64, "hash64") & MASK64
    return ((h64 >> 12) | ((h64 << 52) & MASK64)) & MASK64


def probe(words, base, rounds, hash32):
    """Probe filter. Returns True on hit, False on miss.

    Round k tests words[base XOR k] against the two mask bits of the
    current rotated hash. The hash starts as hash32 * MASK_CONST and
    rotates right 12 after each non-final round. Round 0 is always
    tested, even when rounds is 0, so max(rounds, 1) rounds run.
    """
    # words is the sparse probe-word map (index -> qword): a list
    # or tuple indexes by position and a dict subclass can spell a
    # hit through __getitem__ for an index it does not hold, so
    # only an exact dict is the modelled map.
    if type(words) is not dict:
        raise ValueError("words must be an exact dict")
    # rounds is the table +0x4 dword, compared unsigned against the
    # dword round counter (cmp 0x4(%r12),%r10d at 0x5f08e4a).
    # base is the dword word index probe_base produces (a dword
    # count times a dword hash, shifted right 32), XORed with the
    # dword round counter: read it at dword width too, so 2**32
    # is index 0 and -1 is index 0xffffffff, not a negative
    # Python index aliasing the last supplied word.
    base = _exact(base, "base") & MASK32
    rounds = _exact(rounds, "rounds") & MASK32
    h = ((_exact(hash32, "hash32") & MASK32) * MASK_CONST) & MASK64
    for k in range(max(rounds, 1)):
        b0, b1 = mask_bits(h)
        word = _exact(words[base ^ k], "probe word") & MASK64
        if not (word & (1 << b0)) or not (word & (1 << b1)):
            return False
        h = ror12(h)
    return True


def chain_gate(levels):
    """Prefix-chain gate. Returns 'probe' or 'inner'.

    ``levels`` is a list of four (virtual, predicate) pairs, where
    ``predicate`` is the bool the +0xa0 virtual would return if called
    (ignored when the level is skipped). At each of the first three
    levels, a virtual exactly equal to KNOWN_FN is skipped and the
    chain descends; any other virtual is called: False goes to the
    inner seek, True goes straight to the probe. The fourth level is
    always called with the same two outcomes.
    """
    # The chain is exactly four (virtual, predicate) levels: a
    # shorter all-known chain used to fall off the end into
    # AssertionError, a dict/string walked its keys/characters,
    # and a generator was consumed. The virtual is a qword
    # address, so a float spelling of KNOWN_FN must not skip a
    # level; the predicate is the bool the virtual returns, so a
    # truthy "false" must not take the probe arm. A skipped
    # level's predicate stays unread, as documented.
    if type(levels) not in (list, tuple) or len(levels) != 4:
        raise ValueError("levels must be a list of four pairs")
    for i, level in enumerate(levels):
        if type(level) not in (list, tuple) or len(level) != 2:
            raise ValueError("level must be a (virtual, predicate) pair")
        virtual, predicate = level
        if _exact(virtual, "virtual") & MASK64 == KNOWN_FN and i < 3:
            continue
        if type(predicate) is not bool:
            raise ValueError("predicate must be a bool")
        return "probe" if predicate else "inner"
    raise AssertionError("fourth level must call, never skip")


def seek_gate(table, holder28, target_len, levels, words, count,
              rounds, hash32, perf_byte, timer_start, timer_end,
              inner_valid):
    """Whole seek gate. Returns (outcome, ready, counters, timer_add).

    outcome is 'inner' (inner seek + valid + refresh ran) or 'miss'
    (ready False, no inner seek, no refresh). counters maps the perf
    counter offsets (+0x140 entry, +0x200 hit, +0x208 miss) to their
    increments; all are gated on perf_byte > 1. timer_add is
    timer_end - timer_start when the timer was installed
    (perf_byte > 2) and its start value is nonzero, else None; the
    timer record is destroyed on every exit path in that case.
    """
    # The native gates are unsigned byte compares (cmpb $0x1 and
    # cmpb $0x2, ja/jbe), so only the low byte is ever read.
    perf_byte = _exact(perf_byte, "perf_byte") & 0xFF
    counters = {}
    if perf_byte > 1:
        counters[0x140] = 1
    timer_add = None
    # Timer start/end are qword slots: 2**64 spells the zero
    # start that installs no add, and elapsed wraps at 64 bits.
    if perf_byte > 2 and _exact(timer_start, "timer_start") & MASK64:
        timer_add = ((_exact(timer_end, "timer_end") & MASK64)
                     - (_exact(timer_start, "timer_start") & MASK64)) & MASK64

    def inner():
        # inner_valid is the bool the inner seek's valid() leaves
        # in the ready flag, like the chain predicate: a truthy
        # "false" (or 1/None/[]) is not that bool and must not
        # become the ready result. Checked here, on the inner
        # arm only: the miss arm runs no inner seek, so its
        # inner_valid stays unread.
        if type(inner_valid) is not bool:
            raise ValueError("inner_valid must be a bool")
        return ("inner", inner_valid, counters, timer_add)

    if isinstance(table, numbers.Number) and type(table) is not int:
        # A float/bool/Fraction spelling hashes and compares
        # equal to the null qword (0.0 and False both spell
        # it) yet is not the null pointer, so it slipped
        # past the null test below and ran the chain/probe
        # arms for a table nobody supplied.
        raise ValueError("table must be a pointer value")
    # 0x5f08d01: cmpq $0x0,0x28(%rbx) tests the table pointer at 64-bit width.
    if table is None or (type(table) is int and (table & MASK64) == 0):
        return inner()
    if chain_gate(levels) == "inner":
        return inner()
    if probe(words, probe_base(count, hash32), rounds, hash32):
        if perf_byte > 1:
            counters[0x200] = 1
        return inner()
    if perf_byte > 1:
        counters[0x208] = 1
    return ("miss", False, counters, timer_add)
