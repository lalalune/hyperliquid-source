"""Python model of the node #115 ObjectRegistry lifecycle (RE-001).

Models the behaviour pinned by research/work-items/RE-001-objectregistry-lifecycle-115:
the ObjectRegistry control block (vtable 0x64d8f00), the 0xc0-byte
registry layout, the constructor that seeds the libraries vector
with the default library and then replays the global registrar
map, AddLibrary, the function-local-static singleton getter, the
clone that links its parent to the singleton, the TTL library
registration, and the teardown order of _M_dispose.

The model mirrors the binary's observable semantics only. The
0x70..0x98 region of the registry is 40 bytes the binary
zero-initialises and never reads or writes in any pinned
routine; the model keeps it as opaque zeroed bytes and records
that as an open unknown. The map insert is a plain binary-tree
insert: the binary uses std::_Rb_tree (with balancing), but the
destroy order the model exercises depends only on the node
links, not on the balance. The TTL creator at 0x6208290 is a
large unpinned function; the model takes it as an opaque
callable, exactly as the binary invokes it through the
std::function invoker.
"""

ARTIFACT_DIGEST = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
CONTROL_BLOCK_VTABLE = 0x64D8F00
CONTROL_BLOCK_TYPEINFO = (
    "St23_Sp_counted_ptr_inplace"
    "IN7rocksdb14ObjectRegistryESaIvE"
    "LN9__gnu_cxx12_Lock_policyE2EE"
)
MAKE_SHARED_TAG = "St19_Sp_make_shared_tag"
PATTERN_ENTRY_TYPEINFO = "N7rocksdb13ObjectLibrary12PatternEntryE"
LIBRARY_CB_VTABLE = 0x64D00F0
FRESH_COUNTS = 0x100000001
BLOCK_SIZE = 0xD0
OBJECT_SIZE = 0xC0
LIBRARY_BLOCK_SIZE = 0x90
NODE_SIZE = 0x50

# Registry layout (offsets inside the 0xc0-byte object).
LIBRARIES_OFFSET = 0x00
NAMES_OFFSET = 0x18
MAP_OFFSET = 0x30
PARENT_OFFSET = 0x60
UNKNOWN_OFFSET = 0x70
UNKNOWN_SIZE = 0x28
MUTEX_OFFSET = 0x98

# Globals.
PACKED_COUNTS = 0x459B20
SELECTOR = 0x64ED290
REGISTRY_GUARD = 0x65090F8
REGISTRY_HOLDER = 0x6509100
LIBRARY_GUARD = 0x6509108
LIBRARY_HOLDER = 0x6509110
REGISTRAR_MAP = 0x6509540
TTL_CREATOR = 0x6208290
BUILD_GIT_SHA = "6a436150417120a3f9732d65a2a5c2b8d19b60fc"
BUILD_GIT_TAG = "rocksdb_build_git_tag:v8.1.1"
BUILD_DATE = "rocksdb_build_date:2023-04-06 16:38:52"

# The selector byte at 0x64ed290: 0 selects `lock xadd`, nonzero
# selects a plain `addl`. Both paths produce the same counts.
selector = 0


# --- exact-record gates ----------------------------------------------------
# The binary's records are plain-memory structs: a spelling the struct
# cannot hold (bool credited as a count, float selector byte, corrupt
# late tree node) must be refused before any mutation, never credited
# as a lifecycle outcome.

def _exact_int(value, what, lo=None, hi=None):
    if type(value) is not int:
        raise ValueError("%s must be an exact int" % what)
    if lo is not None and value < lo:
        raise ValueError("%s out of range" % what)
    if hi is not None and value > hi:
        raise ValueError("%s out of range" % what)
    return value


def _exact_str(value, what):
    if type(value) is not str:
        raise ValueError("%s must be an exact str" % what)
    return value


def _exact_bool(value, what):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % what)
    return value


def _exact_list(value, what):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % what)
    return value


def _events_snapshot(events, what="events"):
    _exact_list(events, what)
    for e in events:
        _exact_str(e, what + " entry")
    return events


def _selector_snapshot():
    return _exact_int(selector, "selector byte", 0, 255)


class ControlBlock:
    """The 0x10-byte header of a make-shared block."""

    def __init__(self, vtable, use=1, weak=1):
        self.vtable = _exact_int(vtable, "control block vtable", 0)
        self.use = _exact_int(use, "use count", 0)
        self.weak = _exact_int(weak, "weak count", 0)
        self.disposed = False
        self.destroyed = False
        self.events = []

    def _snapshot(self):
        _exact_int(self.vtable, "control block vtable", 0)
        _exact_int(self.use, "use count", 0)
        _exact_int(self.weak, "weak count", 0)
        _exact_bool(self.disposed, "disposed flag")
        _exact_bool(self.destroyed, "destroyed flag")
        _events_snapshot(self.events, "control block events")
        return self

    def _update(self, delta):
        self._snapshot()
        _exact_int(delta, "count delta")
        if delta == 0:
            raise ValueError("count delta must be nonzero")
        if self.use + delta < 0:
            raise ValueError("use count would go below zero")
        # The binary gates every count update on the selector byte.
        self.events.append(
            "lock xadd" if _selector_snapshot() == 0 else "plain addl")
        self.use += delta

    def release_use(self, owner):
        """_M_release on the use count. Returns True when this
        release is the last use, so _M_dispose + _M_destroy run."""
        self._snapshot()
        _owner_snapshot(owner)
        if self.destroyed or self.disposed or self.use == 0:
            raise ValueError("use count released after dispose")
        if self.use == 1 and self.weak == 1:
            # Fast path (1, 1): dispose + destroy inline.
            self._dispose(owner)
            self._destroy()
            return True
        self._update(-1)
        if self.use == 0:
            self._dispose(owner)
            self.release_weak()
            return True
        return False

    def release_weak(self):
        self._snapshot()
        if self.destroyed or self.weak == 0:
            raise ValueError("weak count released below zero")
        self.weak -= 1
        if self.weak == 0:
            self._destroy()

    def _dispose(self, owner):
        self._snapshot()
        _owner_snapshot(owner)
        if self.disposed:
            raise ValueError("control block disposed twice")
        self.disposed = True
        # Only an ObjectRegistry owner has a dispose the model
        # pins here; an ObjectLibrary owner's teardown is the
        # library packet's behaviour (RE-001 #3983), not this
        # packet's, so it is not invoked from this model.
        if owner is not None and hasattr(owner, "dispose"):
            owner.dispose()

    def _destroy(self):
        self._snapshot()
        if self.destroyed:
            raise ValueError("control block destroyed twice")
        self.destroyed = True

    def get_deleter(self, typeinfo_name):
        """_M_get_deleter: the _Sp_make_shared_tag typeinfo
        returns the object; `*`-prefixed names return None;
        otherwise the name must equal this block's typeinfo."""
        self._snapshot()
        _exact_str(typeinfo_name, "typeinfo name")
        if typeinfo_name == MAKE_SHARED_TAG:
            return self
        if typeinfo_name.startswith("*"):
            return None
        return self if typeinfo_name == CONTROL_BLOCK_TYPEINFO else None


def _owner_snapshot(owner, _seen=None):
    """Validate a control-block owner before dispose touches it: an
    ObjectRegistry owner must hold an exact record, any other owner
    with a dispose slot must hold a callable there."""
    if owner is None:
        return None
    if isinstance(owner, ObjectRegistry):
        return owner._snapshot(_seen)
    if hasattr(owner, "dispose"):
        if not callable(owner.dispose):
            raise ValueError("owner dispose slot is not callable")
    return owner


class SharedPtr:
    """A 16-byte shared_ptr {object, control block}."""

    def __init__(self, obj, cb):
        self.obj = obj
        self.cb = cb

    def _snapshot(self, _seen=None):
        if (self.obj is None) != (self.cb is None):
            raise ValueError("shared_ptr object/control pair is torn")
        if self.cb is not None:
            if not isinstance(self.cb, ControlBlock):
                raise ValueError("shared_ptr control block is not exact")
            self.cb._snapshot()
            _owner_snapshot(self.obj, _seen)
        return self

    def copy(self):
        self._snapshot()
        if self.cb is not None:
            self.cb._update(1)
        return SharedPtr(self.obj, self.cb)

    def release(self):
        self._snapshot()
        if self.cb is None:
            return False
        done = self.cb.release_use(self.obj)
        self.cb = None
        self.obj = None
        return done


class WeakPtr:
    """A 16-byte weak_ptr {object, control block}."""

    def __init__(self, obj, cb):
        self.obj = obj
        self.cb = cb

    def _snapshot(self):
        if (self.obj is None) != (self.cb is None):
            raise ValueError("weak_ptr object/control pair is torn")
        if self.cb is not None:
            if not isinstance(self.cb, ControlBlock):
                raise ValueError("weak_ptr control block is not exact")
            self.cb._snapshot()
        return self

    def release(self):
        self._snapshot()
        if self.cb is None:
            return
        if self.cb.weak == 0:
            # This weak copy's count was already released through a
            # sibling weak_ptr sharing the block; clearing the pair
            # is the whole release.
            self.cb = None
            self.obj = None
            return
        self.cb.release_weak()
        self.cb = None
        self.obj = None


class MapNode:
    """A 0x50-byte map node: color, parent, left, right, the
    0x20-byte string key, and the weak_ptr value."""

    def __init__(self, key, weak):
        self.color = 0
        self.parent = None
        self.left = None
        self.right = None
        self.key = _exact_str(key, "map key")
        self.weak = weak

    def _snapshot(self):
        _exact_int(self.color, "node color", 0, 1)
        _exact_str(self.key, "map key")
        if self.weak is not None:
            if not isinstance(self.weak, WeakPtr):
                raise ValueError("map value is not a weak_ptr record")
            self.weak._snapshot()
        for child in (self.parent, self.left, self.right):
            if child is not None and not isinstance(child, MapNode):
                raise ValueError("map node link is not a node record")
        return self

    def _subtree_snapshot(self):
        """Whole-subtree record: acyclic, parent links consistent,
        keys strictly ordered. Returns nodes in destroy order."""
        order = []
        seen = set()

        def walk(node, parent, lo, hi):
            if id(node) in seen:
                raise ValueError("map tree has a cycle or shared node")
            seen.add(id(node))
            node._snapshot()
            if node.parent is not parent:
                raise ValueError("map node parent link is torn")
            if lo is not None and not lo < node.key:
                raise ValueError("map tree order is torn")
            if hi is not None and not node.key < hi:
                raise ValueError("map tree order is torn")
            if node.right is not None:
                walk(node.right, node, node.key, hi)
            order.append(node)
            if node.left is not None:
                walk(node.left, node, lo, node.key)

        walk(self, self.parent, None, None)
        return order

    def destroy(self, events):
        """The rec-destroy routine 0x61f81d0: recurse the right
        child, release the weak_ptr, destroy the string key,
        delete the node, then move to the left sibling."""
        _events_snapshot(events)
        for node in self._subtree_snapshot():
            if node.weak is not None:
                node.weak.release()
                events.append("release weak %s" % node.key)
            events.append("destroy key %s" % node.key)
            events.append("delete node %s" % node.key)


class RegistryMap:
    """The std::map at registry +0x30: key-compare, the RB
    header (color 0, parent = root, left/right = header when
    empty), and the node count."""

    def __init__(self):
        self.color = 0
        self.root = None
        self.leftmost = self
        self.rightmost = self
        self.count = 0
        self.nodes = {}

    def _snapshot(self):
        _exact_int(self.color, "map header color", 0, 1)
        _exact_int(self.count, "map node count", 0)
        if type(self.nodes) is not dict:
            raise ValueError("map node index must be an exact dict")
        if self.leftmost is not self or self.rightmost is not self:
            raise ValueError("map header links are torn")
        if self.root is None:
            if self.count != 0 or self.nodes:
                raise ValueError("empty map header holds nodes")
            return []
        if not isinstance(self.root, MapNode):
            raise ValueError("map root is not a node record")
        if self.root.parent is not None:
            raise ValueError("map root has a parent")
        order = self.root._subtree_snapshot()
        if len(order) != self.count or len(self.nodes) != self.count:
            raise ValueError("map count does not match its tree")
        for node in order:
            if self.nodes.get(node.key) is not node:
                raise ValueError("map node index does not match its tree")
        return order

    def insert(self, key, weak):
        self._snapshot()
        _exact_str(key, "map key")
        if weak is not None:
            if not isinstance(weak, WeakPtr):
                raise ValueError("map value is not a weak_ptr record")
            weak._snapshot()
            if weak.cb is not None and (weak.cb.destroyed
                                        or weak.cb.weak == 0):
                raise ValueError("map value weak_ptr is already released")
        if key in self.nodes:
            # std::map insert: an existing key keeps its node.
            return self.nodes[key]
        node = MapNode(key, weak)
        if self.root is None:
            self.nodes[key] = node
            self.root = node
            self.count = 1
            return node
        cur = self.root
        while True:
            if key < cur.key:
                if cur.left is None:
                    cur.left = node
                    node.parent = cur
                    break
                cur = cur.left
            else:
                if cur.right is None:
                    cur.right = node
                    node.parent = cur
                    break
                cur = cur.right
        self.nodes[key] = node
        self.count += 1
        return node

    def destroy(self, events):
        """The dispose-time tree teardown: the loop at
        0x61f87a0 walks the root the same way rec-destroy does."""
        _events_snapshot(events)
        if self.root is not None:
            self._snapshot()
            self.root.destroy(events)
        else:
            self._snapshot()
        self.root = None
        self.count = 0
        self.nodes = {}


class SharedPtrVector:
    """A vector<shared_ptr> with the binary's growth rule:
    _M_realloc_insert doubles the capacity (minimum one
    element) and bumps the copied control block's use count."""

    def __init__(self):
        self.items = []
        self.capacity = 0
        self.events = []

    def _snapshot(self):
        _exact_list(self.items, "vector items")
        _exact_int(self.capacity, "vector capacity", 0)
        _events_snapshot(self.events, "vector events")
        if self.capacity != 0 and self.capacity & (self.capacity - 1):
            raise ValueError("vector capacity is not a growth capacity")
        if len(self.items) > self.capacity:
            raise ValueError("vector holds more than its capacity")
        for shared in self.items:
            if not isinstance(shared, SharedPtr):
                raise ValueError("vector element is not a shared_ptr record")
            shared._snapshot()
        return self

    def append(self, shared):
        self._snapshot()
        if not isinstance(shared, SharedPtr):
            raise ValueError("vector element is not a shared_ptr record")
        shared._snapshot()
        if shared.cb is None:
            raise ValueError("vector element holds no control block")
        if len(self.items) == self.capacity:
            new_capacity = max(1, self.capacity * 2)
            self.capacity = new_capacity
            self.events.append("grow to %d" % new_capacity)
        # _M_realloc_insert copies the 16-byte element from *rdx
        # and bumps the copied control block's use count, on
        # both the grow and the in-place paths.
        if shared.cb is not None:
            shared.cb._update(1)
        self.items.append(SharedPtr(shared.obj, shared.cb))

    def destroy(self, events):
        """The vec-sharedptr-destroy routine 0x61f89e0:
        release every element's control block, then free the
        buffer."""
        self._snapshot()
        _events_snapshot(events)
        for shared in self.items:
            shared.release()
            events.append("release library")
        self.items = []
        self.capacity = 0
        events.append("free buffer")


class ObjectLibrary:
    """A make-shared ObjectLibrary (0x90-byte block, control
    block vtable 0x64d00f0). Only the name matters here."""

    def __init__(self, name):
        self.name = _exact_str(name, "library name")
        self.cb = ControlBlock(LIBRARY_CB_VTABLE)

    def _snapshot(self):
        _exact_str(self.name, "library name")
        if not isinstance(self.cb, ControlBlock):
            raise ValueError("library control block is not exact")
        self.cb._snapshot()
        return self


class ObjectRegistry:
    """The 0xc0-byte ObjectRegistry object."""

    def __init__(self):
        self.libraries = SharedPtrVector()
        self.names = []
        self.map = RegistryMap()
        self.parent = None
        self.unknown = bytearray(UNKNOWN_SIZE)
        self.mutex_locked = False
        self.disposed = False
        self.events = []

    def _snapshot(self, _seen=None):
        if _seen is None:
            _seen = set()
        if id(self) in _seen:
            raise ValueError("registry parent chain has a cycle")
        _seen = _seen | {id(self)}
        if not isinstance(self.libraries, SharedPtrVector):
            raise ValueError("libraries vector is not exact")
        self.libraries._snapshot()
        _exact_list(self.names, "names vector")
        for name in self.names:
            _exact_str(name, "registered name")
        if not isinstance(self.map, RegistryMap):
            raise ValueError("registry map is not exact")
        self.map._snapshot()
        if self.parent is not None:
            if not isinstance(self.parent, SharedPtr):
                raise ValueError("parent is not a shared_ptr record")
            self.parent._snapshot(_seen)
        if type(self.unknown) is not bytearray:
            raise ValueError("unknown region must be exact bytes storage")
        if len(self.unknown) != UNKNOWN_SIZE:
            raise ValueError("unknown region size is torn")
        _exact_bool(self.mutex_locked, "mutex state")
        _exact_bool(self.disposed, "disposed flag")
        _events_snapshot(self.events, "registry events")
        return self

    def lock(self):
        # pthread_mutex_lock on this+0x98; the binary throws
        # __throw_system_error on failure.
        self._snapshot()
        if self.disposed:
            raise ValueError("disposed registry locked")
        if self.mutex_locked:
            raise ValueError("registry mutex locked twice")
        self.mutex_locked = True

    def unlock(self):
        self._snapshot()
        if not self.mutex_locked:
            raise ValueError("registry mutex unlocked while unlocked")
        self.mutex_locked = False

    def add_library(self, name, creator):
        """AddLibrary 0x61f8dc0. Returns -1 when the name is
        empty or the creator's manager is null; otherwise 0.
        The creator is invoked with (new library, name) after
        the library is appended and the mutex released."""
        self._snapshot()
        if self.disposed:
            raise ValueError("library added to a disposed registry")
        if self.mutex_locked:
            raise ValueError("library added while the mutex is held")
        _exact_str(name, "library name")
        if not name or creator is None:
            return -1
        if not callable(creator):
            raise ValueError("library creator is not callable")
        self.names.append(name)
        library = ObjectLibrary(name)
        temp = SharedPtr(library, library.cb)
        self.lock()
        self.libraries.append(temp)
        self.unlock()
        try:
            creator(library, name)
        finally:
            temp.release()
        return 0

    def dispose(self):
        """Control-block _M_dispose 0x61f8760: release the
        parent shared_ptr, destroy the map tree, destroy the
        names vector, destroy the libraries vector."""
        self._snapshot()
        if self.disposed:
            raise ValueError("registry disposed twice")
        if self.mutex_locked:
            raise ValueError("registry disposed while its mutex is held")
        self.disposed = True
        if self.parent is not None:
            self.parent.release()
            self.events.append("release parent")
            self.parent = None
        self.map.destroy(self.events)
        for name in self.names:
            self.events.append("destroy name %s" % name)
        self.names = []
        self.libraries.destroy(self.events)

    def clone(self):
        """Clone 0x61f9400: a new registry whose parent
        shared_ptr is the singleton, otherwise zeroed."""
        self._snapshot()
        if self.disposed:
            raise ValueError("disposed registry cloned")
        child = ObjectRegistry()
        child.parent = singleton_shared()
        return child


# The function-local-static singleton (guard 0x65090f8, holder
# 0x6509100) and the default library it is seeded with.
_singleton = None
_singleton_cb = None
_default_library = None


def default_library():
    """ObjectLibrary::Default 0x61f8b60: returns the holder
    address 0x6509110 (the singleton shared_ptr), building
    the library named "default" on the first call."""
    global _default_library
    if _default_library is None:
        _default_library = ObjectLibrary("default")
    else:
        if not isinstance(_default_library, ObjectLibrary):
            raise ValueError("default library holder is torn")
        _default_library._snapshot()
    return _default_library


def construct(default_lib, registrar_nodes):
    """The registry constructor 0x61f91b0: zero the fields,
    seed libraries[0] with the default library via
    _M_realloc_insert, then replay the global registrar map,
    calling AddLibrary once per node in map order."""
    if not isinstance(default_lib, ObjectLibrary):
        raise ValueError("default library is not exact")
    default_lib._snapshot()
    _exact_list(registrar_nodes, "registrar nodes")
    nodes = []
    for node in registrar_nodes:
        if type(node) not in (list, tuple) or len(node) != 2:
            raise ValueError("registrar node is not a name/creator pair")
        name, creator = node
        _exact_str(name, "registrar name")
        if creator is not None and not callable(creator):
            raise ValueError("registrar creator is not callable")
        nodes.append((name, creator))
    registry = ObjectRegistry()
    registry.libraries.append(SharedPtr(default_lib, default_lib.cb))
    for name, creator in nodes:
        registry.add_library(name, creator)
    return registry


def singleton():
    """The registry getter 0x61f92b0."""
    global _singleton, _singleton_cb
    if _singleton is None:
        if _singleton_cb is not None:
            raise ValueError("singleton holder pair is torn")
        _singleton_cb = ControlBlock(CONTROL_BLOCK_VTABLE)
        _singleton = construct(default_library(), REGISTRAR_NODES)
    else:
        if not isinstance(_singleton, ObjectRegistry):
            raise ValueError("singleton holder is torn")
        if not isinstance(_singleton_cb, ControlBlock):
            raise ValueError("singleton control block is torn")
        _singleton._snapshot()
        _singleton_cb._snapshot()
    return _singleton


def singleton_shared():
    """The getter's by-value return: a shared_ptr copy of the
    singleton (one use-count bump), as stored into a clone's
    +0x60 parent slot."""
    registry = singleton()
    _singleton_cb._snapshot()
    if _singleton_cb.disposed or _singleton_cb.destroyed:
        raise ValueError("singleton shared_ptr copied after dispose")
    _singleton_cb._update(1)
    return SharedPtr(registry, _singleton_cb)


# The global registrar map at 0x6509540, replayed by the
# constructor. The binary's map is empty at static-init time;
# the names below are the registration calls the constructor
# replays in map order (the packet records the map itself, not
# a fabricated entry list).
REGISTRAR_NODES = []


def registrar_init():
    """Static initializer 0x620b470: initialise the registrar
    unordered_map (buckets = self+0x30, bucket_count 1,
    before_begin 0, element_count 0, max_load_factor 1.0,
    next_resize 0) and the three build-info globals."""
    return {
        "buckets": "self+0x30",
        "bucket_count": 1,
        "before_begin": 0,
        "element_count": 0,
        "max_load_factor": 1.0,
        "next_resize": 0,
        "git_sha": BUILD_GIT_SHA,
        "git_tag": BUILD_GIT_TAG,
        "build_date": BUILD_DATE,
    }


def register_ttl(creator):
    """TTL registration 0x62069f0: register a hardcoded "TTL"
    library into the singleton. Unlike AddLibrary it appends
    only to the libraries vector (not the names vector) and
    invokes the creator with (new library, empty string)."""
    if not callable(creator):
        raise ValueError("TTL creator is not callable")
    registry = singleton()
    registry._snapshot()
    if registry.disposed:
        raise ValueError("TTL registered into a disposed registry")
    if registry.mutex_locked:
        raise ValueError("TTL registered while the mutex is held")
    library = ObjectLibrary("TTL")
    temp = SharedPtr(library, library.cb)
    registry.lock()
    registry.libraries.append(temp)
    registry.unlock()
    try:
        creator(library, "")
    finally:
        temp.release()
    return library
