"""Model of the node #115 value transition routine at 0x5a2f550.

Transcribed from the digest-verified work binary (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
The routine is a four-state transition over one environment
object. The state byte at env +0x90 selects the arm through a
four-entry relative jump table at 0x938f54:

  state 0: copy the binary64 at env +0x0 to env +0x8; if it
    compares equal to 0.0 (ordered), store state 1 and return 0.
    Otherwise store it at env +0x10, clear the tag byte at
    env +0x88, and run the helper arm below.
  state 3: run the helper arm directly (no copy, no tag clear).
  helper arm: call the helper (0x5a2f760) with env +0x10 and the
    routine's own second argument forwarded unmodified. If the
    helper returns true, store state 3 and return 1. If it
    returns false and the tag byte is 3 by then, release the
    counted field at env +0x20 (decrement its counter; on zero
    call the destructor selected by the flag byte at env +0x18)
    and release the field at env +0x28 via 0x5a52490; store
    state 1 and return 0 either way.
  states 1 and 2: the completion and panicking resume guards
    unwind without local cleanup or a state write.
  helper unwind: drop the slot at +0x10 via 0x5a55e70, using
    the same tag-3 test and releases as the false path.
  destructor unwind: release +0x28 once. A first exception
    escaping the helper or a release stores state 2 before
    resuming. A second exception during cleanup is terminal.

States above 3 are not modelled: the binary would dispatch
through table slots past the four in-window entries, and no
caller-visible write of such a state is pinned. The state, tag
and flag fields are single bytes, so each is read at byte width:
only its low 8 bits select the arm (a stored 0x100 reads as
state 0, a tag of 0x103 reads as tag 3, a flag of 0x100 reads
as flag clear). Each such field, the qword arc counter and the
helper's AL verdict must be an exact integer when read: a bool
does not alias a native operand and a float/string/None is
refused with ValueError instead of crashing on the mask. The
binary64 at +0x0 is likewise an exact float when the state-0 arm
reads it. Fields on an arm that never reads them stay unread.
The environment itself must be an exact Env and the event log an
exact list: a subclass/duck env can spell fields through
properties and swallow the state/copy/slot stores, and a list
subclass can swallow event appends, so the routine would report
a transition that never landed.
"""

if __package__:
    from .async_duration_step_2f760_115 import CleanupPanic as HelperCleanupPanic
    from .shared_release_52490_115 import CleanupPanic, PANIC_MESSAGE, PANIC_SHIM
else:
    from async_duration_step_2f760_115 import CleanupPanic as HelperCleanupPanic
    from shared_release_52490_115 import CleanupPanic, PANIC_MESSAGE, PANIC_SHIM


ROUTINE = 0x5A2F550
ROUTINE_FDE = (0x5A2F550, 0x5A2F661)
JUMP_TABLE = 0x938F54
TABLE_TARGETS = (0x5A2F571, 0x5A2F60E, 0x5A2F601, 0x5A2F597)

VALUE_OFFSET = 0x0
COPY_OFFSET = 0x8
SLOT_OFFSET = 0x10
FLAG_OFFSET = 0x18
ARC_OFFSET = 0x20
FIELD28_OFFSET = 0x28
TAG_OFFSET = 0x88
STATE_OFFSET = 0x90

HELPER = 0x5A2F760
HELPER_FDE = (0x5A2F760, 0x5A2FA70)
RELEASE = 0x5A52490
RELEASE_FDE = (0x5A52490, 0x5A52518)
CLEANUP_SLOT = 0x5A55E70

ARC_DTOR_FLAG_SET = 0x5CE8DA0    # via GOT slot 0x64dfdc8
ARC_DTOR_FLAG_CLEAR = 0x5CE86D0  # via GOT slot 0x64dfdb8

GLOBAL_CELL = 0x64B8130
GLOBAL_CELL_VALUE = 0x4326C1
GUARD_COMPLETION = 0x1681E60     # via GOT slot 0x64e1368
GUARD_PANICKING = 0x1681E80      # via GOT slot 0x64e1360
GUARD_MESSAGE_COMPLETION = "`async fn` resumed after completion"
GUARD_MESSAGE_PANICKING = "`async fn` resumed after panicking"


def _read(value, name, mask):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask



def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: attribute lookup also finds a str-subclass key
    # hash/eq-matching the field name (and a class attribute
    # spelling a deleted slot), so the model read a value nobody
    # stored under the documented name. A respelled or deleted
    # field refuses like every other malformed spelling; fields
    # on arms that never read them stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing field %r" % (name,))


class Env:
    """The environment object the routine transitions."""

    def __init__(self, value=0.0, flag=0, arc_count=1, tag=0,
                 state=0):
        self.value = value        # binary64 at +0x0
        self.copy = None          # binary64 at +0x8 (None = unwritten)
        self.slot = None          # binary64 at +0x10 (None = unwritten)
        self.flag = flag          # byte at +0x18
        self.arc_count = arc_count  # counter cell behind +0x20
        self.tag = tag            # byte at +0x88
        self.state = state        # byte at +0x90


def _guard_unwind(events, guard, message):
    events.append("guard %#x called with global cell %#x"
                  % (guard, GLOBAL_CELL))
    return ("unwind", message)


def _cleanup(events, site, operation):
    try:
        operation()
    except CleanupPanic:
        raise
    except BaseException as second:
        # A second unwind during cleanup is terminal whatever
        # its type: a BaseException out of the release reached
        # the same panic shim, it did not resume the first.
        events.append("cleanup panic %#x at %#x" % (PANIC_SHIM, site))
        raise CleanupPanic(PANIC_MESSAGE) from second


def _drop_slot(env, events, on_drop, *, unwinding):
    # 0x5a2f5b1 inline, or 0x5a55e74 with slot = env + 0x10.
    if _read(_field(env, "tag"), "tag", 0xFF) != 3:
        return
    dtor = (ARC_DTOR_FLAG_SET if _read(_field(env, "flag"), "flag", 0xFF)
            else ARC_DTOR_FLAG_CLEAR)
    env.arc_count = (_read(_field(env, "arc_count"), "arc_count",
                           (1 << 64) - 1) - 1) & ((1 << 64) - 1)
    events.append("arc counter at +0x20 decremented to %d" % _field(env, "arc_count"))

    def release():
        events.append("release field +0x28 via %#x" % RELEASE)
        if on_drop is not None:
            on_drop(RELEASE)

    if _field(env, "arc_count") == 0:
        events.append("arc destructor %#x called" % dtor)
        if on_drop is not None:
            try:
                on_drop(dtor)
            except CleanupPanic:
                raise
            except BaseException:
                # 0x5a2f61b inline or 0x5a55ec5 in the slot drop.
                # The pad releases +0x28 on every unwind: a
                # destructor raising KeyboardInterrupt/SystemExit
                # skipped the release entirely.
                _cleanup(events, 0x5A55EDC if unwinding else 0x5A2F629, release)
                raise
    release()


def _poison(env, events):
    env.state = 2
    events.append("state := 2; resume unwind")


def _helper_arm(env, helper, arg, events, on_drop):
    events.append("helper %#x called with env +0x10 and the "
                  "forwarded second argument" % HELPER)
    try:
        verdict = helper(env, arg, events)
    except (CleanupPanic, HelperCleanupPanic):
        raise
    except BaseException:
        # Helper unwind drops the slot and poisons (state := 2)
        # on every unwind type; a BaseException helper left the
        # slot live and the state at 3, so the next resume
        # re-entered the helper arm instead of the panicking
        # guard. Terminal cleanup panics still bypass, above.
        events.append("drop slot +0x10 via %#x" % CLEANUP_SLOT)
        _cleanup(events, 0x5A2F65B,
                 lambda: _drop_slot(env, events, on_drop, unwinding=True))
        _poison(env, events)
        raise
    if _read(verdict, "helper verdict", 0xFF):
        env.state = 3
        events.append("state := 3")
        return ("returned", 1)
    try:
        _drop_slot(env, events, on_drop, unwinding=False)
    except CleanupPanic:
        raise
    except BaseException:
        _poison(env, events)
        raise
    env.state = 1
    events.append("state := 1")
    return ("returned", 0)


def transition(env, helper, arg, events, *, on_drop=None):
    """Run one transition of the routine at 0x5a2f550.

    helper is the verdict callable for 0x5a2f760: it receives
    (env, arg, events), may rewrite _field(env, "tag"), and returns AL.
    Optional on_drop(target) models the selected destructor or
    shared release. Exceptions from either callable unwind.
    CleanupPanic represents a terminal call to 0x1680cab.
    arg is the routine's second argument, forwarded to the
    helper unmodified and otherwise unread. Returns
    ("returned", 0|1) or ("unwind", guard message).
    """
    # Exact Env/list only, before any field read or write: a
    # subclass or duck env can fake the state/value reads and
    # swallow the copy/slot/state stores, a list subclass can
    # swallow appends, and a tuple/str log crashed with a raw
    # AttributeError after the copy write had already landed.
    if type(env) is not Env:
        raise ValueError("env must be an exact Env")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    state = _read(_field(env, "state"), "state", 0xFF)
    if state == 0:
        # The +0x0 field is a binary64: an int/bool spelling
        # compares equal to 0.0 and would take the completion
        # arm, and a str/None would be copied to +0x8/+0x10 as
        # the slot value. Refuse before any write; arms that
        # never read the value leave it unread.
        if type(_field(env, "value")) is not float:
            raise ValueError("value must be an exact binary64 float")
        env.copy = _field(env, "value")
        events.append("copy +0x0 -> +0x8")
        if _field(env, "value") == 0.0:
            env.state = 1
            events.append("state := 1")
            return ("returned", 0)
        env.slot = _field(env, "value")
        env.tag = 0
        events.append("store +0x0 -> +0x10; tag := 0")
        return _helper_arm(env, helper, arg, events, on_drop)
    if state == 3:
        return _helper_arm(env, helper, arg, events, on_drop)
    if state == 1:
        return _guard_unwind(events, GUARD_COMPLETION,
                             GUARD_MESSAGE_COMPLETION)
    if state == 2:
        return _guard_unwind(events, GUARD_PANICKING,
                             GUARD_MESSAGE_PANICKING)
    raise ValueError("state byte %#x not modelled" % state)
