"""Model of the DBOptionsConfigurable option-group vector (node #115).

Pinned by research/work-items/RE-001-dboptions-groups-115/:
rocksdb::Configurable::RegisterOptions (0x6099ce0) appends one 0x30-byte
record {std::string name; void* base; unordered_map* map} to the vector
at owner+0x08 (begin +0x08, end +0x10, capacity-end +0x18). The
DBOptionsConfigurable ctor (0x60a47f0) registers exactly two groups, in
order: "MutableDBOptions" (base owner+0x20, map 0x6506dc0, 19 entries)
then "ImmutableDBOptions" (base owner+0x98, map 0x6506d80, 81 entries).
Both names are longer than 15 chars, so both take the heap-backed
string path in the builder; the vector grows 0 -> 1 -> 2 elements
(capacity rule per #3257: 1 for an empty vector, else min(2*size,
MAX_SIZE), MAX_SIZE = (2**63 - 1) // 48).
"""

SSO_LIMIT = 15
ELEMENT_SIZE = 0x30
MAX_SIZE = (2**63 - 1) // 48

MUTABLE_MAP = 0x6506DC0
MUTABLE_ENTRIES = 19
IMMUTABLE_MAP = 0x6506D80
IMMUTABLE_ENTRIES = 81

def _pinned(name, expected):
    # SSO_LIMIT is the 15-char libstdc++ SSO bound,
    # ELEMENT_SIZE the 0x30 RegisterOptions record,
    # MAX_SIZE the (2**63-1)//48 vector capacity
    # cap, and MUTABLE_MAP/ENTRIES and
    # IMMUTABLE_MAP/ENTRIES the two groups the
    # DBOptionsConfigurable ctor 0x60a47f0
    # registers (maps 0x6506dc0/0x6506d80, 19/81
    # entries): rebound, a name took the other
    # string path, elements/capacity were sized
    # another way, or other maps/counts were
    # registered as the two ctor groups.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('SSO_LIMIT', 15)
    _pinned('ELEMENT_SIZE', 0x30)
    _pinned('MAX_SIZE', (2 ** 63 - 1) // 48)
    _pinned('MUTABLE_MAP', 0x6506DC0)
    _pinned('MUTABLE_ENTRIES', 19)
    _pinned('IMMUTABLE_MAP', 0x6506D80)
    _pinned('IMMUTABLE_ENTRIES', 81)



def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _signed(value, bits, name):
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
        self.name = _name(name)
        self.base_offset = _exact(base_offset, 64, "base_offset")
        self.map_addr = _exact(map_addr, 64, "map_addr")
        self.map_entries = _entries(map_entries)

    @property
    def heap_backed(self) -> bool:
        """libstdc++ SSO: names longer than 15 chars live on the heap."""
        _pinned_constants()
        return len(_name(_field(self, "name")).encode()) > SSO_LIMIT

    @property
    def element_bytes(self) -> int:
        _pinned_constants()
        return ELEMENT_SIZE

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"OptionGroup(name={_name(_field(self, 'name'))!r}, "
                f"base=+{_exact(_field(self, 'base_offset'), 64, 'base_offset'):#x}, "
                f"map={_exact(_field(self, 'map_addr'), 64, 'map_addr'):#x}, "
                f"entries={_entries(_field(self, 'map_entries'))})")


class GroupVector:
    """The std::vector<OptionGroup> triple at owner+0x08..+0x18."""

    def __init__(self):
        self.groups: list[OptionGroup] = []
        self.capacity = 0

    def _check_groups(self):
        # The groups are the vector's element range: a container
        # replaced after construction (a dict spelling its keys,
        # a string its characters, fake elements) otherwise
        # spells the size the growth rule reads, and a tuple
        # crashed raw on the append after capacity had moved.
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
        _pinned_constants()
        return self.size * ELEMENT_SIZE

    def register(self, name: str, base_offset: int, map_addr: int,
                 map_entries: int) -> OptionGroup:
        """rocksdb::Configurable::RegisterOptions append (0x6099ce0).

        Growth path (end == capacity-end) reallocates first; otherwise
        the record is written into the slot at end. Either way end
        advances by exactly one 0x30-byte element.
        """
        _pinned_constants()
        # Validate the record and the capacity qword before any
        # mutation: a refused spelling grows nothing and appends
        # nothing.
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


def build_dboptions_configurable() -> GroupVector:
    """The two RegisterOptions calls of DBOptionsConfigurable (0x60a47f0).

    Call 1 at 0x60a492a: ("MutableDBOptions", owner+0x20, 0x6506dc0).
    Call 2 at 0x60a50f2: ("ImmutableDBOptions", owner+0x98, 0x6506d80).
    The vector starts empty (begin=end=capacity-end=0), so both calls
    take the growth path.
    """
    _pinned_constants()
    vec = GroupVector()
    vec.register("MutableDBOptions", 0x20, MUTABLE_MAP, MUTABLE_ENTRIES)
    vec.register("ImmutableDBOptions", 0x98, IMMUTABLE_MAP, IMMUTABLE_ENTRIES)
    return vec
