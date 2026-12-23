"""Model of the ChrootFileSystem option-group vector (node #115).

Pinned by research/work-items/RE-001-chrootfs-group-115/:
rocksdb::Configurable::RegisterOptions (0x6099ce0) appends one 0x30-byte
record {std::string name; void* base; unordered_map* map} to the vector
at owner+0x08 (begin +0x08, end +0x10, capacity-end +0x18). The
ChrootFileSystem ctor (0x5feeab0) registers exactly one group:
"chroot_dir" (base owner+0x30, the chroot-dir std::string member, map
0x6505240, exactly one entry: key "chroot_dir", type 9 = string,
verification 0, flags 0, offset 0, no callbacks). The name is 10 chars,
so it takes the SSO path in the builder; the vector already holds the
base class's empty-name group (FileSystemWrapper ctor 0x5fe7210, base
owner+0x20, map 0x65051e0, pinned by open PR #4398), so the
chroot_dir registration is the second element and the vector grows
1 -> 2 (capacity rule per #3257: 1 for an empty vector, else
min(2*size, MAX_SIZE), MAX_SIZE = (2**63 - 1) // 48).
"""

SSO_LIMIT = 15
ELEMENT_SIZE = 0x30
MAX_SIZE = (2**63 - 1) // 48

BASE_MAP = 0x65051E0
CHROOT_MAP = 0x6505240
CHROOT_ENTRIES = 1
CHROOT_TYPE = 9  # string, per merged RE-001-optiontypeinfo-mismatches-115

def _pinned(name, expected):
    # SSO_LIMIT/ELEMENT_SIZE/MAX_SIZE are the
    # libstdc++ SSO limit, the 0x30-byte record and
    # the vector growth cap; BASE_MAP/CHROOT_MAP/
    # CHROOT_ENTRIES/CHROOT_TYPE are the two option
    # maps, the single chroot_dir entry and its
    # string type 9: rebound, heap/byte-size/growth
    # answers and the registered groups spelled a
    # layout the ctors never registered.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('SSO_LIMIT', 15)
    _pinned('ELEMENT_SIZE', 0x30)
    _pinned('MAX_SIZE', (2**63 - 1) // 48)
    _pinned('BASE_MAP', 0x65051E0)
    _pinned('CHROOT_MAP', 0x6505240)
    _pinned('CHROOT_ENTRIES', 1)
    _pinned('CHROOT_TYPE', 9)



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
    # The name/key is a std::string byte sequence and heap_backed
    # measures its UTF-8 byte length: a lone-surrogate spelling
    # has no UTF-8 bytes, so it was stored/registered and only
    # crashed raw on the heap_backed read. Refuse it up front.
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("name must be UTF-8 encodable") from None
    return value


def _entries(value):
    return None if value is None else _exact(value, 64, "map_entries")


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: a deleted field crashed raw with AttributeError on
    # the attribute read, and a str-subclass key hash-equal to
    # name/groups/capacity/pack spelled a field nobody stored
    # under that name (heap_backed, size and the growth rule
    # were read from it). Refuse both like every other
    # malformed spelling here.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing field %s" % name)


class OptionGroup:
    """One 0x30-byte element: name string + options base + map pointer."""

    def __init__(self, name: str, base_offset: int, map_addr: int,
                 map_entries: int | None):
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


class MapEntry:
    """One OptionTypeInfo map entry (key + pack/flags/offset/callbacks)."""

    def __init__(self, key: str, pack: int, flags: int, offset: int,
                 callbacks: bool):
        self.key = _name(key)
        self.pack = _exact(pack, 64, "pack")
        self.flags = _exact(flags, 64, "flags")
        self.offset = _signed(offset, 64, "offset")
        if type(callbacks) is not bool:
            raise ValueError("callbacks must be a bool")
        self.callbacks = callbacks

    @property
    def option_type(self) -> int:
        """Low dword of the pack is the OptionType."""
        return _exact(_field(self, 'pack'), 64, 'pack') & 0xFFFFFFFF

    @property
    def verification(self) -> int:
        """High dword of the pack is the OptionVerification."""
        return (_exact(_field(self, 'pack'), 64, 'pack') >> 32) & 0xFFFFFFFF


class GroupVector:
    """The std::vector<OptionGroup> triple at owner+0x08..+0x18."""

    def __init__(self):
        self.groups: list[OptionGroup] = []
        self.capacity = 0

    def _check_groups(self) -> list:
        # The stored vector is a list of 0x30-byte records: a
        # reassigned string/dict/tuple counted its
        # characters/keys/elements as groups, a generator
        # crashed len(), and a phantom element spelled a size
        # the vector never held.
        groups = _field(self, "groups")
        if type(groups) is not list or any(
                type(existing) is not OptionGroup
                for existing in groups):
            raise ValueError("groups must be a list of OptionGroup")
        return groups

    @property
    def size(self) -> int:
        return len(self._check_groups())

    @property
    def byte_size(self) -> int:
        _pinned_constants()
        return self.size * ELEMENT_SIZE

    def register(self, name: str, base_offset: int, map_addr: int,
                 map_entries: int | None) -> OptionGroup:
        """rocksdb::Configurable::RegisterOptions append (0x6099ce0).

        Growth path (end == capacity-end) reallocates first; otherwise
        the record is written into the slot at end. Either way end
        advances by exactly one 0x30-byte element.
        """
        _pinned_constants()
        # Validate the record and the capacity qword before any
        # mutation: a refused spelling grows nothing and appends
        # nothing.
        groups = self._check_groups()
        size = len(groups)
        group = OptionGroup(name, base_offset, map_addr, map_entries)
        capacity = _exact(_field(self, "capacity"), 64, "capacity")
        if capacity > MAX_SIZE:
            raise ValueError("capacity above MAX_SIZE: vector triple broken")
        if capacity < size:
            raise ValueError("capacity below size: vector triple broken")
        if size == capacity:
            capacity = 1 if capacity == 0 else min(
                2 * size, MAX_SIZE)
        self.capacity = capacity
        groups.append(group)
        return group


def build_chrootfs() -> GroupVector:
    """The registrations behind one ChrootFileSystem (0x5feeab0).

    Base first, FileSystemWrapper ctor 0x5fe7210 call 0x5fe7292
    (#4398): ("", owner+0x20, 0x65051e0). Then this packet, host call
    0x5feeb6a: ("chroot_dir", owner+0x30, 0x6505240). The vector starts
    empty (zeroed by base ctor 0x5fe7080), so the first call grows it
    0 -> 1 and the second grows it 1 -> 2.
    """
    _pinned_constants()
    vec = GroupVector()
    vec.register("", 0x20, BASE_MAP, None)
    vec.register("chroot_dir", 0x30, CHROOT_MAP, CHROOT_ENTRIES)
    return vec


def chroot_dir_entry() -> MapEntry:
    """The single entry of map 0x6505240 (static initializer 0x5fef080).

    Pack 0x9 at record+0xa8: type 9 (string), verification 0.
    Flags 0x0 at record+0xb0. Offset 0, no callbacks.
    """
    _pinned_constants()
    return MapEntry("chroot_dir", 0x9, 0x0, 0, False)
