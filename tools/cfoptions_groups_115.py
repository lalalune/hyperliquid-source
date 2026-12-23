"""Model of the ConfigurableCFOptions option-group vector (node #115).

Pinned by research/work-items/RE-001-cfoptions-groups-115/:
rocksdb::Configurable::RegisterOptions (0x6099ce0) appends one 0x30-byte
record {std::string name; void* base; unordered_map* map} to the vector
at owner+0x08 (begin +0x08, end +0x10, capacity-end +0x18). The
ConfigurableCFOptions ctor (0x6086e00) registers exactly two groups, in
order: "MutableCFOptions" (base owner+0x20, map 0x6506b20, 62 entries)
then "ImmutableCFOptions" (base owner+0x218, map 0x6506ae0, 31 entries).
Both names are longer than 15 chars, so both take the heap-backed
string path in the builder; the vector grows 0 -> 1 -> 2 elements
(capacity rule per #3257: 1 for an empty vector, else min(2*size,
MAX_SIZE), MAX_SIZE = (2**63 - 1) // 48).
"""


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

SSO_LIMIT = 15
ELEMENT_SIZE = 0x30
MAX_SIZE = (2**63 - 1) // 48

MUTABLE_MAP = 0x6506B20
MUTABLE_ENTRIES = 62
IMMUTABLE_MAP = 0x6506AE0
IMMUTABLE_ENTRIES = 31

def _pinned(name, expected):
    # SSO_LIMIT is the 15-char libstdc++ SSO bound,
    # ELEMENT_SIZE the 0x30-byte record, MAX_SIZE
    # the growth cap, and the map addresses/entry
    # counts the two registered groups: rebound,
    # heap-backed/byte-size/growth/groups spelled
    # another layout.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)


def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _signed(value, bits, name):
    _require_fields('_exact')
    value = _exact(value, bits, name)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _name(value):
    if type(value) is not str:
        raise ValueError("name must be a string")
    # The name is a std::string byte sequence: a lone surrogate
    # has no UTF-8 encoding, so heap_backed would crash on it
    # long after construction accepted it.
    try:
        value.encode()
    except UnicodeEncodeError:
        raise ValueError("name must be UTF-8 encodable")
    return value


def _entries(value):
    _require_fields('_exact')
    return _exact(value, 64, "map_entries")


def _field(obj, name):
    # A modelled field deleted after construction is a malformed
    # object, refused like every other malformed spelling here
    # instead of crashing raw with AttributeError at the read.
    # Only an exact str key in the instance dict is the stored
    # field: membership plus subscript also found a
    # str-subclass key hash-equal to name/groups/capacity, so
    # the heap-backed name test, the vector size, and the
    # growth rule in register were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    # Static refusal: type(obj).__name__ is a metaclass
    # attribute lookup, so a hostile metaclass __name__ could
    # raise (or run side effects) while formatting this
    # refusal and replace the ValueError with its own error.
    raise ValueError("missing field %s" % name)


class OptionGroup:
    """One 0x30-byte element: name string + options base + map pointer."""

    def __init__(self, name: str, base_offset: int, map_addr: int, map_entries: int):
        _require_fields('_entries', '_exact', '_name')
        self.name = _name(name)
        self.base_offset = _exact(base_offset, 64, "base_offset")
        self.map_addr = _exact(map_addr, 64, "map_addr")
        self.map_entries = _entries(map_entries)

    @property
    def heap_backed(self) -> bool:
        """libstdc++ SSO: names longer than 15 chars live on the heap."""
        _require_fields('SSO_LIMIT', '_field', '_name')
        _pinned('SSO_LIMIT', 15)
        return len(_name(_field(self, "name")).encode()) > SSO_LIMIT

    @property
    def element_bytes(self) -> int:
        _require_fields('ELEMENT_SIZE')
        _pinned('ELEMENT_SIZE', 0x30)
        return ELEMENT_SIZE

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        _require_fields('_entries', '_exact', '_field', '_name')
        return (f"OptionGroup(name={_name(_field(self, 'name'))!r}, "
                f"base=+{_exact(_field(self, 'base_offset'), 64, 'base_offset'):#x}, "
                f"map={_exact(_field(self, 'map_addr'), 64, 'map_addr'):#x}, "
                f"entries={_entries(_field(self, 'map_entries'))})")


class GroupVector:
    """The std::vector<OptionGroup> triple at owner+0x08..+0x18."""

    def __init__(self):
        _require_fields('OptionGroup')
        self.groups: list[OptionGroup] = []
        self.capacity = 0

    def _check_groups(self):
        # The groups are the vector's element range: a container
        # replaced after construction (a dict spelling its keys,
        # a string its characters, fake elements) otherwise
        # spells the size the growth rule reads, and a tuple
        # crashed raw on the append after capacity had moved.
        _require_fields('OptionGroup', '_field')
        groups = _field(self, "groups")
        if type(groups) is not list or any(
                type(group) is not OptionGroup
                for group in groups):
            raise ValueError("groups is not a plain list of OptionGroup")
        return groups

    @property
    def size(self) -> int:
        return len(self._check_groups())

    @property
    def byte_size(self) -> int:
        _require_fields('ELEMENT_SIZE')
        _pinned('ELEMENT_SIZE', 0x30)
        return self.size * ELEMENT_SIZE

    def register(self, name: str, base_offset: int, map_addr: int,
                 map_entries: int) -> OptionGroup:
        """rocksdb::Configurable::RegisterOptions append (0x6099ce0).

        Growth path (end == capacity-end) reallocates first; otherwise
        the record is written into the slot at end. Either way end
        advances by exactly one 0x30-byte element.
        """
        # Validate the record and the capacity qword before any
        # mutation: a refused spelling grows nothing and appends
        # nothing.
        _require_fields('MAX_SIZE', 'OptionGroup', '_exact', '_field')
        _pinned('MAX_SIZE', (2**63 - 1) // 48)
        _pinned('ELEMENT_SIZE', 0x30)
        group = OptionGroup(name, base_offset, map_addr, map_entries)
        self._check_groups()
        capacity = _exact(_field(self, "capacity"), 64, "capacity")
        if capacity > MAX_SIZE:
            raise ValueError("capacity above MAX_SIZE: vector triple broken")
        if capacity < self.size:
            raise ValueError("capacity below size: vector triple broken")
        if self.size == capacity:
            capacity = 1 if capacity == 0 else min(
                2 * self.size, MAX_SIZE)
        self.capacity = capacity
        self.groups.append(group)
        return group


def build_cfoptions_configurable() -> GroupVector:
    """The two RegisterOptions calls of ConfigurableCFOptions (0x6086e00).

    Call 1 at 0x608749a: ("MutableCFOptions", owner+0x20, 0x6506b20).
    Call 2 at 0x6087ce8: ("ImmutableCFOptions", owner+0x218, 0x6506ae0).
    The vector starts empty (begin=end=capacity-end=0), so both calls
    take the growth path.
    """
    _require_fields('GroupVector', 'IMMUTABLE_ENTRIES', 'IMMUTABLE_MAP', 'MUTABLE_ENTRIES', 'MUTABLE_MAP')
    _pinned('MUTABLE_MAP', 0x6506B20)
    _pinned('MUTABLE_ENTRIES', 62)
    _pinned('IMMUTABLE_MAP', 0x6506AE0)
    _pinned('IMMUTABLE_ENTRIES', 31)
    vec = GroupVector()
    vec.register("MutableCFOptions", 0x20, MUTABLE_MAP, MUTABLE_ENTRIES)
    vec.register("ImmutableCFOptions", 0x218, IMMUTABLE_MAP, IMMUTABLE_ENTRIES)
    return vec
