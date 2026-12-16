"""Model for the node #115 batch lookup 0x5f0d740 (RE-014 validation).

See RE-014-batch-lookup-115 and RE-002-node115-rocksdb-batch-probe-width
for the corrected FDE size and descriptor widths. The hash routine
at 0x61c34a0 is taken by contract. This module models the probe
math, flag rules, driver outcomes and sweep.
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
MASK_CONST = 0x9E3779B97F4A7C13
SEED = 0xBC9F1D34

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _exact_bool(value, name):
    # Presence operands are pointer-null tests: truthiness would
    # read the string "false" (or 1, or [0]) as a present pointer
    # and take the wrong arm.
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % name)
    return value


def _exact_dict(value, name):
    # Index maps are plain dicts: a dict subclass could answer
    # .get() differently from its contents, and a list/str would
    # fail with a bare AttributeError instead of refusing.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value



def ror12(x):
    """64-bit rotate right by 12, as the probe loop applies per round."""
    x = _exact(x, "product") & MASK64
    return ((x >> 12) | ((x & 0xFFF) << 52)) & MASK64


def probe_base(count, hash32):
    """High dword of the product of two zero-extended dwords."""
    # 0x5f0da78..0x5f0da9a copies eax to edx, loads eax from
    # [rbx], multiplies in 64 bits and shifts right by 32.
    return ((_exact(count, "count") & MASK32)
            * (_exact(hash32, "hash32") & MASK32)) >> 32


def probe_mask(prod):
    """Two-bit mask of the 64-bit product: bits (prod & 63) and
    ((prod >> 6) & 63)."""
    prod = _exact(prod, "product") & MASK64
    return (1 << (prod & 63)) | (1 << ((prod >> 6) & 63))


def probe_passes(hash32, count, words, rounds):
    """True when every tested round's word contains both mask bits.

    Round k tests words[base XOR k] against the mask of the product
    ror'd k times. The descriptor counts take non-negative integer
    inputs. Only their low dwords participate. Round 0 always runs.
    """
    if type(hash32) is not int:
        raise ValueError("hash32 must be an integer")
    hash32 &= MASK32  # the hash is a dword read
    if type(count) is not int or count < 0:
        raise ValueError("count must be a non-negative integer")
    if type(rounds) is not int or rounds < 0:
        raise ValueError("rounds must be a non-negative integer")
    base = probe_base(count, hash32)
    prod = (hash32 * MASK_CONST) & MASK64
    # The first word is loaded before the unsigned comparison of
    # r10d with [rbx+4] at 0x5f0db56 and jb at 0x5f0db5a.
    n = max(1, rounds & MASK32)
    for k in range(n):
        mask = probe_mask(prod)
        if _exact(words[base ^ k], "probe word") & MASK64 & mask != mask:
            return False
        prod = ror12(prod)
    return True


def batch_flag(options35, host_a60):
    """Stack -0x561: options +0x35 when nonzero, else 1 when
    host +0xa60 is nonzero, else 0."""
    # movzbl 0x35(%rax) at 0x5f0d845 stores %al at -0x561 and
    # test %al,%al decides; the fallback is movzbl 0xa60(%rax),
    # test %al,%al, setne -0x561 at 0x5f0e228..0x5f0e231. Only
    # the low byte of either field participates.
    options35 = _exact(options35, "options byte") & 0xFF
    if options35:
        return options35
    return 1 if _exact(host_a60, "host byte") & 0xFF else 0


def collect_direct(c58_present, host30):
    """Stack -0x578: 1 when host +0xc58 is null, else the host +0x30
    byte. True means copy the view directly; False means run the
    predicate/transform path."""
    # movzbl 0x30(%rax) at 0x5f0d906 stores %al at -0x578,
    # later read with cmpb $0x0,-0x578(%rbp) at 0x5f0d9d0.
    if not _exact_bool(c58_present, "host +0xc58 present"):
        return True
    return _exact(host30, "host byte") & 0xFF != 0


def skip_word(base_skip, range18, range20):
    """Skip bitset word: base +0xf08 OR range +0x18 OR range +0x20."""
    return (_exact(base_skip, "skip word")
            | _exact(range18, "range word")
            | _exact(range20, "range word")) & MASK64


def pair_index(ptr, table):
    """(ptr - (table + 0x18)) / 8, the member-feed pair index."""
    ptr = _exact(ptr, "pointer") & MASK64
    table = _exact(table, "table") & MASK64
    return ((ptr - ((table + 0x18) & MASK64)) & MASK64) // 8


def pair_address(table, index):
    """table + 0x30 + index * 16, the looked-up pair address."""
    table = _exact(table, "table") & MASK64
    index = _exact(index, "index") & MASK64
    return (table + 0x30 + index * 16) & MASK64


def max_update(old, new):
    """Entry +0x68 max-update: the new value wins only when larger."""
    old = _exact(old, "old value") & MASK64
    new = _exact(new, "new value") & MASK64
    return new if new > old else old


def driver_outcome(result_byte, flag_byte):
    """'sweep' when the driver result byte is nonzero, 'status6'
    when only the flag byte is set, else 'next'."""
    # cmpb $0x0,-0x522(%rbp) / -0x521(%rbp) at
    # 0x5f0dd91/0x5f0dd9e: both outcomes test single bytes.
    if _exact(result_byte, "result byte") & 0xFF:
        return "sweep"
    if _exact(flag_byte, "flag byte") & 0xFF:
        return "status6"
    return "next"


def sweep_aftermath(f10, options78, later_clear):
    """After the sweep move and callback: when base +0xf10 reaches
    options +0x78 the fill is skipped and the driver loop resumes;
    otherwise every later clear entry is filled and reaching the
    range end ends the function via the epilogue."""
    if (_exact(f10, "f10") & MASK64) >= \
            (_exact(options78, "options78") & MASK64):
        return ("resume", [])
    # Only the epilogue arm reads later_clear: it is the exact
    # list/tuple of later indices, so a str/dict value must not
    # iterate its characters/keys into the fill records.
    if type(later_clear) not in (list, tuple):
        raise ValueError("later_clear must be an exact list/tuple")
    return ("epilogue",
            [_exact(j, "later index") for j in later_clear])


def run_batch(n, skip, flag, probe_present, probe_pass, driver,
              second_word, f10, options78):
    """End-to-end batch run at model level.

    n: range size; skip: indices already set in the skip bitset;
    flag: driver flag (nonzero takes the direct driver path);
    probe_present: host +0xc60 non-null; probe_pass: index -> bool
    for collected entries; driver: index -> 'sweep'/'status6'/'next';
    second_word: index -> word added to base +0xf10 on a sweep.
    Returns (records, counters, f10, ended) where records maps an
    index to its installed (code, subcode, detail) triple,
    counters holds probe hit/miss counts (perf byte > 1 assumed),
    and ended is 'sweep-epilogue' or 'normal'.
    """
    n = _exact(n, "range size")
    if n < 0:
        raise ValueError("range size must be non-negative")
    if n:
        # skip is the exact set of skipped indices: a str/dict
        # would test membership over characters/keys, and a bool
        # element would alias index 1.
        if type(skip) not in (set, frozenset):
            raise ValueError("skip must be an exact set")
        for i in skip:
            _exact(i, "skip index")
    clear = [i for i in range(n) if i not in skip]
    done = set()
    counters = {"hit": 0, "miss": 0}
    # The driver flag is the -0x561 byte, read with
    # cmpb $0x0,-0x561(%rbp) (e.g. 0x5f0d8da).
    if _exact(flag, "flag byte") & 0xFF and \
            _exact_bool(probe_present, "host +0xc60 present") and clear:
        _exact_dict(probe_pass, "probe_pass")
        for i in clear:
            if _exact_bool(probe_pass.get(i, False), "probe result"):
                counters["hit"] += 1
            else:
                done.add(i)
                counters["miss"] += 1
    records = {}
    ended = "normal"
    for i in range(n):
        if i in skip or i in done:
            continue
        _exact_dict(driver, "driver")
        outcome = driver.get(i, "next")
        if type(outcome) is not str:
            raise ValueError("driver outcome must be an exact string")
        if outcome == "sweep":
            _exact_dict(second_word, "second_word")
            f10 = ((_exact(f10, "f10") & MASK64)
                   + (_exact(second_word.get(i, 0), "second word")
                      & MASK64)) & MASK64
            skip = set(skip) | {i}
            later = [j for j in range(i + 1, n)
                     if j not in skip and j not in done]
            how, filled = sweep_aftermath(f10, options78, later)
            for j in filled:
                records[j] = (10, 0, None)
            if how == "epilogue":
                ended = "sweep-epilogue"
                break
        elif outcome == "status6":
            records[i] = (6, 0, None)
    return records, counters, f10, ended
