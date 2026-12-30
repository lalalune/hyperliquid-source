"""Python model of the node #115 keyed lookup finalize pair:
the wrapper 0x606c680 and the lookup 0x5d52660 it calls.

The wrapper takes a node in rdi and two values, reads the
key pointer at node +0x68, and, when the key is present,
calls the lookup with (key, value1, value2, &node +0x08,
&node +0x20), storing the lookup's return byte at node
+0x60. The lookup searches the key object's tree for the
smallest field >= value1 and accepts it only when it is
unsigned-below value2; on acceptance it writes the matched
field to *out1 and calls the payload callee with (out2,
candidate + 0x28), then releases the auxiliary structure.
The auxiliary callee, the release callee, and the payload
callee are opaque here: only their argument lists, order,
and presence on each path are pinned. Comparisons are
unsigned 64-bit, as the binary's jb/jae instructions show.
The model assumes a finite tree and raises on a null node
or key, mirroring the binary's unconditional dereferences.
"""

WRAPPER = 0x606C680
LOOKUP = 0x5D52660
WRAPPER_FDE = (0x606C680, 0x606C6A5)
LOOKUP_FDE = (0x5D52660, 0x5D52765)
KEY_OFFSET = 0x68
OUT1_OFFSET = 0x08
OUT2_OFFSET = 0x20
FLAG_OFFSET = 0x60
TREE_HEADER_OFFSET = 0xCA8
TREE_ROOT_OFFSET = 0xCB0
AUX_OFFSET = 0x988
NODE_LEFT_OFFSET = 0x10
NODE_RIGHT_OFFSET = 0x18
NODE_KEY_OFFSET = 0x20
PAYLOAD_OFFSET = 0x28
AUX_CALLEE = 0x606CA40
AUX_RELEASE_CALLEE = 0x60D52F0
PAYLOAD_CALLEE = 0x5D4E140
SLOT_REPLACE_CALL = 0x5D4CD33
TAIL_JUMP_SITE = 0x606C6D6
TAIL_JUMP_CALLER_FDE = (0x606C6B0, 0x606C6DB)
TAIL_HELPER = 0x606C190
MASK64 = (1 << 64) - 1


def _is_null_pointer(value):
    # Key slots and tree links are qword pointers with observed
    # null tests: wide-zero integer spellings take those null arms.
    # The top-level node argument has no target null test and is not
    # normalized here. Node/key objects and tree tokens stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    A field deleted after construction used to crash with a raw
    AttributeError -- for a deleted tree slot, after the aux
    callee had already run -- instead of the ValueError every
    other malformed spelling gets. Only fields actually read
    are checked.
    """
    # Only an exact str key in the instance dict is the stored
    # slot: __getattribute__ also spelled a deleted slot
    # through a class attribute, and found a str-subclass
    # instance-dict key through hash equality, so the walk
    # searched/wrote a field nobody stored on the object.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (label, name))


class TreeNode:
    """One tree node: compared field plus left/right children."""

    def __init__(self, key, left=None, right=None):
        self.key = key
        self.left = left
        self.right = right


class Key:
    """A key object: the tree root plus a header sentinel.

    The header sentinel is a distinct object standing for the
    header address at key +0xca8; the walk returns the
    not-found result when the candidate is still the sentinel.
    """

    def __init__(self, root=None):
        self.root = root
        self.header = object()


class Node:
    """A node being finalized: its fields plus its key object."""

    def __init__(self, key=None):
        self.key = key
        self.fields = {}


class RecordingHooks:
    """Stand-in callees that record every call in order."""

    def __init__(self):
        self.events = []

    def aux_lookup(self, aux, value1, value2, node):
        self.events.append(("aux_lookup", aux, value1, value2, node,
                            OUT1_OFFSET, node, OUT2_OFFSET))

    def aux_release(self, aux):
        self.events.append(("aux_release", aux))

    def payload(self, node, candidate):
        self.events.append(("payload", node, OUT2_OFFSET, candidate,
                            PAYLOAD_OFFSET))


def lookup_52660(key, value1, value2, node, hooks,
                 out1_present=True, out2_present=True):
    """Run the 0x5d52660 lookup; return 1 on a range match, else 0.

    node supplies the out addresses (+0x08 and +0x20) and
    receives the matched field at +0x08 on success. Passing
    out1_present or out2_present as False models a null out
    pointer, which returns 0 before any callee runs.
    """
    # The out-presence flags model null out pointers: a truthy
    # spelling ("false", 1, a lying __bool__) would run the
    # lookup for an out pointer that is not there.
    # Slot offsets/mask are pinned: rebound, the match
    # landed in a foreign slot.
    if globals().get("OUT1_OFFSET") != 0x08 or \
            globals().get("OUT2_OFFSET") != 0x20 or \
            globals().get("PAYLOAD_OFFSET") != 0x28 or \
            globals().get("MASK64") != (1 << 64) - 1 or \
            globals().get("LOOKUP") != 0x5D52660:
        raise ValueError("keyed lookup constants are not pinned")
    if type(out1_present) is not bool or type(out2_present) is not bool:
        raise ValueError("out presence flags must be bools")
    # 0x5d52672..0x5d52699 returns before forming key + 0x988.
    if not out1_present or not out2_present:
        return 0
    if _is_null_pointer(key):
        raise ValueError("null key")
    # value1/value2 arrive in registers and the compared field is a
    # qword, so all three are read at unsigned 64-bit width.
    value1 = _exact(value1, "value1")
    value2 = _exact(value2, "value2")
    # The key/node are the modelled objects: a foreign key or
    # node crashes on the root/fields reads raw, and one spelling
    # root/header/fields would be searched and written as a
    # record nobody modelled. Checked before any callee runs.
    if type(key) is not Key:
        raise ValueError("key is not an exact modelled key")
    if type(node) is not Node:
        raise ValueError("node is not an exact modelled node")
    # The callees are opaque, but they must be callees: a missing
    # or non-callable hook crashes raw mid-lookup (the release in
    # the finally would mask the walk's own result).
    # Bind each callee exactly once and call the bound objects:
    # validating via getattr and then re-fetching hooks.aux_lookup
    # (etc.) at the call sites lets a hooks object whose attribute
    # access lies -- a property returning a callable on the
    # validation read and a non-callable or a different callee on
    # the call read -- pass validation and then crash raw or run
    # an unvalidated callee mid-lookup; the aux_release re-fetch
    # in the finally could likewise mask the walk's own result.
    aux_lookup = getattr(hooks, "aux_lookup", None)
    aux_release = getattr(hooks, "aux_release", None)
    payload = getattr(hooks, "payload", None)
    for hook_name, hook in (("aux_lookup", aux_lookup),
                            ("aux_release", aux_release),
                            ("payload", payload)):
        if not callable(hook):
            raise ValueError("hooks.%s is not callable" % hook_name)
    _field(key, "root", "Key")
    header = _field(key, "header", "Key")
    # The header is the distinct sentinel object Key builds for
    # key +0xca8: the walk's not-found test is identity against
    # it. A forged header (a string, None, a qword spelling, or
    # worst, a tree node itself) is no sentinel -- aliasing it
    # to the matched candidate makes a genuine in-range field
    # report not-found, with no write and no payload call.
    # Refuse before any callee runs, like the deleted-slot guard.
    if type(header) is not object:
        raise ValueError("key header is not the exact sentinel")
    aux_lookup(key, value1, value2, node)
    # The aux callee is the acquire half of the 0x606ca40/0x60d52f0
    # pair, so its release must run on every exit after it -- in
    # particular when the payload callee (or a node-key guard in the
    # walk) raises, not only on the three normal return paths.
    try:
        # 0x5d526bd loads key->root (0xcb0(%r13)) AFTER 0x606ca40 returns.
        current = _field(key, "root", "Key")
        candidate = header
        seen = set()
        # Root, left and right each have their own qword test. A null
        # child terminates the walk while keeping any earlier candidate.
        while not _is_null_pointer(current):
            if type(current) is not TreeNode:
                raise ValueError(
                    "tree walk holds a non-modelled node")
            if id(current) in seen:
                # A revisited node is a cycle (e.g. a left child
                # pointing back at itself): the walk would descend
                # forever holding the auxiliary structure, never
                # reaching the release. Refuse here, inside the
                # try, so the paired aux release still runs once.
                raise ValueError("tree walk revisits a node")
            seen.add(id(current))
            if _exact(_field(current, "key", "TreeNode"),
                      "node key") < value1:
                current = _field(current, "right", "TreeNode")
            else:
                candidate = current
                current = _field(current, "left", "TreeNode")
        if candidate is header:
            return 0
        candidate_key = _exact(
            _field(candidate, "key", "TreeNode"), "candidate key")
        if candidate_key >= value2:
            return 0
        node_fields = _field(node, "fields", "Node")
        if type(node_fields) is not dict:
            raise ValueError("node fields must be an exact dict")
        node_fields[OUT1_OFFSET] = candidate_key
        payload(node, candidate)
        return 1
    finally:
        aux_release(key)


def finalize_6c680(node, value1, value2, hooks):
    """Run the 0x606c680 wrapper; return the flag byte stored.

    A null key stores 0 at node +0x60 and calls nothing.
    Otherwise the lookup result (0 or 1) is stored at
    node +0x60 and returned.
    """
    # Flag slot/wrapper are pinned: rebound, the flag
    # landed in a foreign slot.
    if globals().get("FLAG_OFFSET") != 0x60 or \
            globals().get("WRAPPER") != 0x606C680:
        raise ValueError("keyed finalize constants are not pinned")
    if node is None:
        raise ValueError("null node")
    if type(node) is not Node:
        raise ValueError("node is not an exact modelled node")
    key = _field(node, "key", "Node")
    if _is_null_pointer(key):
        node_fields = _field(node, "fields", "Node")
        if type(node_fields) is not dict:
            raise ValueError("node fields must be an exact dict")
        node_fields[FLAG_OFFSET] = 0
        return 0
    result = lookup_52660(key, value1, value2, node, hooks)
    node_fields = _field(node, "fields", "Node")
    if type(node_fields) is not dict:
        raise ValueError("node fields must be an exact dict")
    node_fields[FLAG_OFFSET] = result
    return result
