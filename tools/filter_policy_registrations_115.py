"""Python model of node #115's builtin FilterPolicy registrations (RE-001).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Models the builtin registrar 0x6137fe0, which registers nine FilterPolicy
factories under the single map key 'FilterPolicy' (one inlined, eight
through the per-factory registrar 0x6137810), and the nine creator
invokers those factories carry. Evidence lives in
research/work-items/RE-001-filter-policy-registrations-115/.

Registration flow (per factory):

    registrar(library)                       [0x6137fe0]
      -> entry_builder(entry, name_part)     [0x6134be0, cited]
      -> vec_append(entry.names, full_name)  [0x61350b0, cited]
      -> per_factory_registrar(library, entry, factory)  [0x6137810]
           -> register(library+0x28, "FilterPolicy")     [0x5fd1da0]
           -> append the new FactoryEntry record to the map node

Creator contract (from the dispatch, #4458): the invoker takes
(record, name, &slot, &string), stores the new raw object at the slot,
releases the previous object through its vtable slot 1 when non-null,
and returns the new object. Eight of the nine split the requested name
on ':' (0x61d2380) and parse the second part as a double (0x61d1e30);
the builtin creator 0x612de10 does no parsing at all.

Matching: the model's find_factory implements the documented reading of
the PatternEntry -- the requested name's first ':'-segment must equal
the entry name or one of its recorded pattern parts (the alias names
in the table below, e.g. 'rocksdb.BloomFilter' beside 'bloomfilter'),
and among same-name entries the one whose option
elements match the trailing segments wins (most specific). The exact
matching semantics of PatternEntry Matches (0x61f8670) are cited, not
pinned, so the matcher is a model of the recorded pattern, not a
binary claim.

The ':true' ribbon factory is the table's exception: it builds a
0x40-byte BloomFilterPolicy (vtable 0x64d4f20), not a RibbonFilterPolicy.
The plain and ':' ribbon factories build 0x48-byte RibbonFilterPolicy
objects (vtable 0x64d52e0). Whether upstream intends that is an open
unknown; the invoker bodies are pinned, the intent is not.
"""
def _endswith_strict(value, suffix, *args):
    """endswith() that refuses an empty computed suffix.

    value.endswith(suffix) with a computed suffix that happens to
    be "" (or b"", an empty tuple, or a tuple containing "") matches
    every value: "anything".endswith("") is True, so a suffix that
    silently collapsed to empty -- a missing field, a stripped
    marker, an empty config entry -- turns this check into an
    unconditional pass instead of failing where the suffix was
    produced. Reject an empty suffix; a non-empty suffix (including
    a tuple of non-empty suffixes and the optional start/end slice
    arguments) delegates unchanged to value.endswith.
    """
    suffixes = suffix if isinstance(suffix, tuple) else (suffix,)
    if not suffixes or any(isinstance(p, (str, bytes)) and not p
                           for p in suffixes):
        raise ValueError(
            "endswith suffix is empty; refusing an unconditional "
            "match for %r" % (value,))
    return value.endswith(suffix, *args)




def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

# The pinned routines.
REGISTRAR = 0x6137FE0          # builtin FilterPolicy registrar
PER_FACTORY_REGISTRAR = 0x6137810  # per-factory registrar
REG_INIT = 0x6138A10           # pthread_once init calling REGISTRAR
REGISTER_HELPER = 0x5FD1DA0    # registry register helper
ENTRY_BUILDER = 0x6134BE0      # PatternEntry builder (cited)
VEC_APPEND = 0x61350B0         # names-vector append (cited)
STR_CTOR = 0x612F730           # std::string ctor from a C string
STR_COPY = 0x612DF20           # string copy helper
SPLIT = 0x61D2380              # ':'-split helper (cited)
PARSE_DOUBLE = 0x61D1E30       # double parse helper (cited)
PARSE_INT = 0x61D1B90          # int parse helper (cited)
BASE_CTOR = 0x612FC30          # shared filter-policy base ctor (cited)
BLOOM_CTOR = 0x6130160         # BloomFilterPolicy ctor wrapper (cited)
BLOOM_HELPER = 0x6131DF0       # Bloom factory helper, ignores its int arg
RIBBON_HELPER = 0x6131EC0      # Ribbon factory helper (cited)
RIBBON_CTOR = 0x6131E40        # RibbonFilterPolicy ctor (cited)

# Map key every registration uses (literal 0x44d20e).
MAP_KEY = "FilterPolicy"

# The nine managers: one 0x2d-byte template at 0x612d2a0 + k*0x30.
# Op 0 stores the lambda typeinfo into *rdi, op 1 stores rsi into *rdi,
# op 2 (clone) and op 3 (destroy) are no-ops (stateless lambdas), as
# is every other op: 0x612d2a4..0x612d2ab test only for 0 and 1.
MANAGER_OP_TYPEINFO = 0
MANAGER_OP_FUNCTOR_PTR = 1
MANAGER_OP_CLONE = 2
MANAGER_OP_DESTROY = 3


def _exact(value, name, mask=(1 << 64) - 1):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _signed(value, name, bits=32):
    _require_fields('_exact')
    value = _exact(value, name, (1 << bits) - 1)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


class FactoryEntry:
    """One registered FilterPolicy factory (a row of the table)."""

    def __init__(self, index, entry_name, pattern_parts, option_elements,
                 manager, invoker, call_site, policy_class, size,
                 vtable, typeinfo, ctor):
        _require_fields('_exact', '_text')
        if type(index) is not int or index < 0:
            raise ValueError("index must be an exact count")
        self.index = index
        self.entry_name = _text(entry_name, "entry name")
        # Snapshot and validate both vectors element by element;
        # a bare string is not a vector of one-character parts.
        if type(pattern_parts) is not list \
                or type(option_elements) is not list:
            raise ValueError("pattern/option fields must be exact lists")
        self.pattern_parts = [_text(part, "pattern part")
                              for part in pattern_parts]
        # option_elements: list of (text, tag) pairs, e.g. (":false", 2).
        # The tag is a dword (movl $0x2,0x20(%r15) at 0x613832f).
        self.option_elements = [
            (_text(text, "option element"),
             _exact(tag, "option tag", 0xFFFFFFFF))
            for text, tag in option_elements]
        self.manager = _exact(manager, "manager")
        self.invoker = _exact(invoker, "invoker")
        self.call_site = _text(call_site, "call site")
        self.policy_class = _text(policy_class, "policy class")
        self.size = _exact(size, "size")
        self.vtable = _exact(vtable, "vtable")
        self.typeinfo = _text(typeinfo, "typeinfo")
        self.ctor = None if ctor is None else _text(ctor, "ctor")

    def __repr__(self):
        return (f"FactoryEntry({self.index}, {self.entry_name!r}, "
                f"invoker={self.invoker:#x}, builds={self.policy_class})")


# The registration table, in registration order. Manager/invoker
# addresses, sizes, vtables and typeinfo names are pinned in
# research/work-items/RE-001-filter-policy-registrations-115/.
REGISTRATIONS = [
    FactoryEntry(
        1, "rocksdb.BuiltinBloomFilter", ["rocksdb.BuiltinBloomFilter"],
        [], 0x612D2A0, 0x612DE10, "inlined in 0x6137fe0; register 0x613818f",
        "rocksdb::ReadOnlyBuiltinFilterPolicy", 0x20, 0x64D4AF0,
        "N7rocksdb27ReadOnlyBuiltinFilterPolicyE", None),
    FactoryEntry(
        2, "bloomfilter", ["bloomfilter", "rocksdb.BloomFilter"],
        [], 0x612D2D0, 0x6134130, "0x613825f -> 0x6137810",
        "rocksdb::BloomFilterPolicy", 0x40, 0x64D4F20,
        "N7rocksdb17BloomFilterPolicyE", "0x6130160"),
    FactoryEntry(
        3, "bloomfilter", ["bloomfilter", "rocksdb.BloomFilter"],
        [(":false", 2)], 0x612D300, 0x61338A0, "0x6138356 -> 0x6137810",
        "rocksdb::BloomFilterPolicy", 0x40, 0x64D4F20,
        "N7rocksdb17BloomFilterPolicyE", "0x6130160"),
    FactoryEntry(
        4, "ribbonfilter", ["ribbonfilter", "rocksdb.RibbonFilter"],
        [(":true", 2)], 0x612D330, 0x6134010, "0x6138450 -> 0x6137810",
        # The asymmetry: the ':true' ribbon factory builds a Bloom policy.
        "rocksdb::BloomFilterPolicy", 0x40, 0x64D4F20,
        "N7rocksdb17BloomFilterPolicyE", "0x6131df0 -> 0x6130160"),
    FactoryEntry(
        5, "ribbonfilter", ["ribbonfilter", "rocksdb.RibbonFilter"],
        [], 0x612D360, 0x6133EF0, "0x61384e3 -> 0x6137810",
        "rocksdb::RibbonFilterPolicy", 0x48, 0x64D52E0,
        "N7rocksdb18RibbonFilterPolicyE", "0x6131ec0 -> 0x6131e40"),
    FactoryEntry(
        6, "ribbonfilter", ["ribbonfilter", "rocksdb.RibbonFilter"],
        [(":", 3)], 0x612D390, 0x6133DC0, "0x61385eb -> 0x6137810",
        "rocksdb::RibbonFilterPolicy", 0x48, 0x64D52E0,
        "N7rocksdb18RibbonFilterPolicyE", "0x6131ec0 -> 0x6131e40"),
    FactoryEntry(
        7, "rocksdb.internal.LegacyBloomFilter",
        ["rocksdb.internal.LegacyBloomFilter"],
        [], 0x612D3C0, 0x61339E0, "0x6138662 -> 0x6137810",
        "rocksdb::test::LegacyBloomFilterPolicy", 0x40, 0x64D4FE0,
        "N7rocksdb4test23LegacyBloomFilterPolicyE", "0x612fc30"),
    FactoryEntry(
        8, "rocksdb.internal.FastLocalBloomFilter",
        ["rocksdb.internal.FastLocalBloomFilter"],
        [], 0x612D3F0, 0x6133B30, "0x61386c9 -> 0x6137810",
        "rocksdb::test::FastLocalBloomFilterPolicy", 0x40, 0x64D50A0,
        "N7rocksdb4test26FastLocalBloomFilterPolicyE", "0x612fc30"),
    FactoryEntry(
        9, "rocksdb.internal.Standard128RibbonFilter",
        ["rocksdb.internal.Standard128RibbonFilter"],
        [], 0x612D420, 0x6133C80, "0x6138730 -> 0x6137810",
        "rocksdb::test::Standard128RibbonFilterPolicy", 0x40, 0x64D5160,
        "N7rocksdb4test29Standard128RibbonFilterPolicyE", "0x612fc30"),
]


class Policy:
    """A policy object built by a creator invoker."""

    def __init__(self, policy_class, size, vtable, bits=None, int_param=None):
        _require_fields('_exact', '_signed', '_text')
        self.policy_class = _text(policy_class, "policy class")
        self.size = _exact(size, "size")
        self.vtable = _exact(vtable, "vtable")
        if bits is not None:
            if type(bits) not in (int, float) or bits != bits \
                    or bits in (float("inf"), float("-inf")):
                raise ValueError("bits must be a finite double")
            try:
                bits = float(bits)
            except OverflowError:
                raise ValueError("bits must be a finite double")
        self.bits = bits            # the parsed double (second ':' part)
        self.int_param = (None if int_param is None
                          else _signed(int_param, "int param"))

    def __repr__(self):
        return (f"Policy({self.policy_class}, size={self.size:#x}, "
                f"vtable={self.vtable:#x}, bits={self.bits}, "
                f"int_param={self.int_param})")


def split_name(name):
    """The observed ':'-split contract of 0x61d2380 (cited, not pinned)."""
    _require_fields('_text')
    return _text(name, "name").split(":")


def parse_double(text):
    """The observed double-parse contract of 0x61d1e30 (cited, not pinned).

    Only a plain decimal spelling parses: Python's float() would
    also accept nan/inf, underscores and surrounding whitespace,
    none of which the native parse produces a finite bits value
    from; an overflowing exponent refuses instead of yielding inf.
    """
    _require_fields('_text')
    text = _text(text, "double text")
    body = text[1:] if text[:1] in ("+", "-") else text
    mantissa, sep, exponent = body.lower().partition("e")
    if sep and (not exponent or exponent in ("+", "-")
                or not exponent.lstrip("+-").isascii()
                or not exponent.lstrip("+-").isdigit()):
        raise ValueError("bad double %r" % text)
    whole, dot, frac = mantissa.partition(".")
    if (not whole and not frac) or (whole and not whole.isascii()) \
            or (whole and not whole.isdigit()) \
            or (frac and not frac.isascii()) \
            or (frac and not frac.isdigit()) or "." in frac:
        raise ValueError("bad double %r" % text)
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("bad double %r" % text)
    return value


def parse_int(text):
    """The observed int-parse contract of 0x61d1b90 (cited, not pinned).

    ASCII decimal only (no underscores/whitespace/unicode digits),
    read at signed-dword width like the native int.
    """
    _require_fields('_signed', '_text')
    text = _text(text, "int text")
    body = text[1:] if text[:1] in ("+", "-") else text
    if not body or not body.isascii() or not body.isdigit():
        raise ValueError("bad int %r" % text)
    # Accumulate at dword width digit by digit: int(text) refused
    # a long digit string outright (Python's int-string digit
    # limit) even though the native int read wraps it at signed
    # dword width, as a short spelling like 4294967297 already
    # does here.
    value = 0
    for char in body:
        value = (value * 10 + (ord(char) - ord("0"))) & 0xFFFFFFFF
    if text[:1] == "-":
        value = (-value) & 0xFFFFFFFF
    return _signed(value, "int param")


def _option_matches(entry, parts):
    """Do the entry's option elements match the requested name's tail?

    Tag 2 elements (':false' / ':true') match when the requested name
    ends with that literal; the tag-3 ':' element matches when the name
    carries a third ':'-separated part. Entries without option elements
    match any suffix.
    """
    _require_fields('_exact', '_text')
    elements = [(_text(text, "option element"),
                 _exact(tag, "option tag", 0xFFFFFFFF))
                for text, tag in entry.option_elements]
    if not elements:
        return True
    for text, tag in elements:
        if tag == 2:
            if not _endswith_strict(":".join(parts), text):
                return False
        elif tag == 3:
            if len(parts) < 3:
                return False
        else:
            return False
    return True


def find_factory(requested_name):
    """Select the factory for a requested name, or None.

    Model of the PatternEntry match: the first ':'-segment must equal
    the entry name or one of its pattern parts (the recorded alias
    names, e.g. 'rocksdb.BloomFilter' for the 'bloomfilter' entries);
    among same-name entries the one with the most matching option
    elements wins. The exact Matches (0x61f8670) semantics are cited,
    not pinned.
    """
    _require_fields('REGISTRATIONS', '_option_matches', '_text', 'split_name')
    parts = split_name(requested_name)
    best = None
    for entry in REGISTRATIONS:
        names = [_text(entry.entry_name, "entry name")]
        names.extend(_text(part, "pattern part")
                     for part in entry.pattern_parts)
        if parts[0] not in names:
            continue
        if not _option_matches(entry, parts):
            continue
        if best is None or len(entry.option_elements) > len(best.option_elements):
            best = entry
    return best


def create(requested_name, slot=None):
    """Run the matched creator for a requested name.

    Returns the new Policy, stored into the slot dict (the out slot) when
    given; a previous object in the slot is released (modelled as
    dropping the reference, as the invokers do through vtable slot 1).
    Raises LookupError when no factory matches.
    """
    _require_fields('Policy', '_exact', 'find_factory', 'parse_double', 'parse_int', 'split_name')
    if slot is not None and type(slot) is not dict:
        raise ValueError("slot must be a dict or None")
    entry = find_factory(requested_name)
    if entry is None:
        raise LookupError(f"no FilterPolicy factory for {requested_name!r}")
    parts = split_name(requested_name)
    # The builtin creator 0x612de10 does no parsing at all: it ignores
    # the requested name, so bits stays None even for a suffixed name.
    invoker = _exact(entry.invoker, "invoker")
    bits = None
    if invoker != 0x612DE10 and len(parts) > 1 and parts[1]:
        bits = parse_double(parts[1])
    int_param = None
    if invoker == 0x6133DC0 and len(parts) > 2 and parts[2]:
        int_param = parse_int(parts[2])
    if invoker == 0x6133EF0:
        int_param = 0
    policy = Policy(entry.policy_class, entry.size, entry.vtable,
                    bits=bits, int_param=int_param)
    if slot is not None:
        slot["policy"] = policy
    return policy


def manager_op(manager, op, functor=None):
    """The lambda manager template (0x612d2a0 shape).

    Op 0 returns the lambda typeinfo, op 1 returns the functor pointer,
    every other op, clone (2) and destroy (3) included, falls through
    to 0x612d2ad (xor eax,eax; ret) and stores nothing: None.
    """
    _require_fields('MANAGER_OP_FUNCTOR_PTR', 'MANAGER_OP_TYPEINFO', 'REGISTRATIONS', '_exact')
    manager = _exact(manager, "manager")
    if manager not in {entry.manager for entry in REGISTRATIONS}:
        raise ValueError("unknown manager %#x" % manager)
    op = _exact(op, "manager op", 0xFFFFFFFF)
    if op == MANAGER_OP_TYPEINFO:
        return "RegisterBuiltinFilterPolicies lambda"
    if op == MANAGER_OP_FUNCTOR_PTR:
        # The functor pointer is read only on this arm.
        return _exact(functor, "functor pointer")
    return None
