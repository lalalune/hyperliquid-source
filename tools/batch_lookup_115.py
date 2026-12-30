"""Model for the node #115 batch lookup 0x5f0d740 (RE-014 validation).

See RE-014-batch-lookup-115 and RE-002-node115-rocksdb-batch-probe-width
for the corrected FDE size and descriptor widths. The hash routine
at 0x61c34a0 is taken by contract. This module models the probe
math, flag rules, driver outcomes and sweep.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
MASK_CONST = 0x9E3779B97F4A7C13
SEED = 0xBC9F1D34

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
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
    # A list/tuple/dict subclass spells the probed words through
    # its own __getitem__ (and skips the exact-shape missing-word
    # refusals below), so a stored failing/missing word can probe
    # as passing. Exact containers and custom indexable tables
    # keep their existing contract.
    if isinstance(words, (list, tuple, dict)) \
            and type(words) is not list and type(words) is not tuple \
            and type(words) is not dict:
        raise ValueError("probe words must be an exact container")
    base = probe_base(count, hash32)
    prod = (hash32 * MASK_CONST) & MASK64
    # The first word is loaded before the unsigned comparison of
    # r10d with [rbx+4] at 0x5f0db56 and jb at 0x5f0db5a.
    n = max(1, rounds & MASK32)
    for k in range(n):
        mask = probe_mask(prod)
        index = base ^ k
        # A plain dict/list/tuple table missing the probed index
        # is a malformed model input, refused like the count,
        # rounds and word spellings above instead of crashing
        # with KeyError/IndexError mid-probe. A float/bool dict
        # key hashes equal to the index, so only an exact-int
        # key counts as present. Custom tables keep their own
        # __getitem__ contract.
        if type(words) is dict and not any(
                type(key) is int and key == index for key in words):
            raise ValueError("probe word %d is missing" % index)
        if type(words) in (list, tuple) and index >= len(words):
            raise ValueError("probe word %d is missing" % index)
        if _exact(words[index], "probe word") & MASK64 & mask != mask:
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
    # Presence is an exact bool operand: truthiness would read
    # "false", 1 or [0] as a present host +0xc58 pointer and
    # take the predicate path the caller never spelled. The
    # host byte stays unread on the null arm.
    if type(c58_present) is not bool:
        raise ValueError("c58_present must be a bool")
    if not c58_present:
        return True
    return _exact(host30, "host byte") & 0xFF != 0


def skip_word(base_skip, range18, range20):
    """Skip bitset word: base +0xf08 OR range +0x18 OR range +0x20."""
    return (_exact(base_skip, "skip word")
            | _exact(range18, "range word")
            | _exact(range20, "range word")) & MASK64


def pair_index(ptr, begin):
    """(ptr - begin) sar 3, the member-feed pair index as a qword.

    begin is the qword stored at table +0x18, not its address."""
    # sub 0x18(%rdx),%rax at 0x5f0e0cc loads the operand from
    # memory; sar $0x3,%rax at 0x5f0e0d0 shifts in the sign.
    ptr = _exact(ptr, "pointer") & MASK64
    begin = _exact(begin, "table +0x18 qword") & MASK64
    diff = (ptr - begin) & MASK64
    if diff >> 63:
        diff -= 1 << 64
    return (diff >> 3) & MASK64


def pair_address(pairs, index):
    """pairs + index * 16, the looked-up pair address.

    pairs is the qword stored at table +0x30, not its address."""
    # shl $0x4,%rax at 0x5f0e0d4, add 0x30(%rdx),%rax at 0x5f0e0d8.
    pairs = _exact(pairs, "table +0x30 qword") & MASK64
    index = _exact(index, "index") & MASK64
    return (pairs + index * 16) & MASK64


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


def sweep_aftermath(f10, options78, clear):
    """After the sweep move and callback: while base +0xf10 is at
    most options +0x78 the fill is skipped and the driver loop
    resumes; once it exceeds the limit every clear entry of the
    whole range is filled and reaching the range end ends the
    function via the epilogue."""
    # cmp %rsi,0x78(%rax) at 0x5f0df69 has the limit on the left,
    # so jae at 0x5f0df6d resumes when options78 >= f10 (unsigned).
    if (_exact(options78, "options78") & MASK64) >= \
            (_exact(f10, "f10") & MASK64):
        # The fill list is read only on the epilogue arm.
        return ("resume", [])
    # The fill is an exact list/tuple of exact indices: list()
    # alone would fill a str's characters or a dict's keys as
    # entry records, and a bool element aliases index 1.
    if type(clear) not in (list, tuple) or any(
            type(i) is not int for i in clear):
        raise ValueError(
            "clear must be a list/tuple of exact indices")
    return ("epilogue", list(clear))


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
    # The model inputs are a skip set and index-keyed dicts. A dict
    # skip silently skips its keys, a list skip treats True as index
    # 1, a non-dict probe/driver map dies with AttributeError only
    # after earlier entries were counted, and a mistyped driver
    # outcome silently reads as "next". Refuse every malformed
    # shape before the probe counts or the driver installs
    # anything, like the exact-integer refusals above.
    if type(skip) not in (set, frozenset) or any(
            type(i) is not int for i in skip):
        raise ValueError("skip must be a set of exact integer indices")
    if type(probe_present) is not bool:
        raise ValueError("probe_present must be a bool")
    for name, table in (("probe_pass", probe_pass),
                        ("driver", driver),
                        ("second_word", second_word)):
        if type(table) is not dict or any(
                type(i) is not int for i in table):
            raise ValueError(
                "%s must be a dict keyed by exact integer indices" % name)
    if any(type(v) is not bool for v in probe_pass.values()):
        raise ValueError("probe_pass values must be bools")
    if any(v not in ("sweep", "status6", "next")
           for v in driver.values()):
        raise ValueError(
            "driver outcomes must be 'sweep', 'status6' or 'next'")
    for v in second_word.values():
        _exact(v, "second word")
    # f10/options78 are qwords: a non-integer f10 was returned
    # verbatim on the no-sweep arm instead of being refused.
    f10 = _exact(f10, "f10") & MASK64
    _exact(options78, "options78")
    clear = [i for i in range(n) if i not in skip]
    done = set()
    counters = {"hit": 0, "miss": 0}
    # The driver flag is the -0x561 byte, read with
    # cmpb $0x0,-0x561(%rbp) (e.g. 0x5f0d8da).
    if _exact(flag, "flag byte") & 0xFF and probe_present and clear:
        for i in clear:
            if _get_strict(probe_pass, i):
                counters["hit"] += 1
            else:
                done.add(i)
                counters["miss"] += 1
    records = {}
    ended = "normal"
    for i in range(n):
        if i in skip or i in done:
            continue
        outcome = _get_strict(driver, i, "next")
        if outcome == "sweep":
            f10 = ((_exact(f10, "f10") & MASK64)
                   + (_exact(_get_strict(second_word, i, 0), "second word")
                      & MASK64)) & MASK64
            skip = set(skip) | {i}
            # The fill rescans from the range start (0x8(%r13) at
            # 0x5f0df73) under range +0x18/+0x20 and base +0xf08
            # (0x5f0df80..0x5f0df88). Neither the status6 install
            # (0x5f0dea8..0x5f0decc) nor a probe miss (stack -0x540
            # only, 0x5f0dbe6) sets those bits, so both are filled.
            unswept = [j for j in range(n) if j not in skip]
            how, filled = sweep_aftermath(f10, options78, unswept)
            for j in filled:
                records[j] = (10, 0, None)
            if how == "epilogue":
                ended = "sweep-epilogue"
                break
        elif outcome == "status6":
            records[i] = (6, 0, None)
    return records, counters, f10, ended
