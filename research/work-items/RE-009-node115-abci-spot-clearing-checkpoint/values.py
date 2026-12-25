"""Construct original MessagePack input values. No captured state is needed."""

import struct

EPOCH = "1970-01-01T00:00:00"
DAY = "2024-01-02"
MAX = 2**64 - 1


def pack(v, value):
    """Use the shared input builders for small arrays, maps, text and bin20."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return v.s(value)
    if value is None:
        return v.NIL
    if isinstance(value, bool):
        return v.H("c3" if value else "c2")
    if isinstance(value, int):
        if -32 <= value <= 127:
            return bytes([value & 255])
        for i in range(4):
            try:
                data = value.to_bytes(1 << i, "big", signed=value < 0)
            except OverflowError:
                continue
            return bytes([(0xD0 if value < 0 else 0xCC) + i]) + data
    if isinstance(value, float):
        return v.H("cb") + struct.pack(">d", value)
    if isinstance(value, list):
        parts = [pack(v, item) for item in value]
        if len(parts) < 16:
            return v.a(parts)
        return v.H("dc") + struct.pack(">H", len(parts)) + b"".join(parts)
    if isinstance(value, dict) and len(value) < 16:
        return v.d([(v.s(key), pack(v, item)) for key, item in value.items()])
    raise ValueError(value)


def pair(key, value):
    return [[key, value]]


def basic():
    tracker = dict(nou=1, nqu=2, mdo=3, utd=[], tto=[], ots=[])
    meta = [[], [], [], [], False, [], [], [], [], [], [], tracker, [], []]
    return [meta, [], [], [], [], [], None, [], [], {}, None, [], [], [[], [], [], [], []]]


def populated(v):
    u, t = v.u, v.T
    hints = ["dateTime", "date", "string", "shortString", "hlPerp", "uInt", "uDecimal"]
    actions = [
        "registerAndAssociateNamedOutcomeFromTemplate",
        "registerQuestionFromTemplate",
        "registerStandaloneOutcomeFromTemplate",
        "settleOutcome",
        "settleQuestion",
    ]
    templates = [
        ["q", ["Question", "q", "prompt", [[str(i), h] for i, h in enumerate(hints)]]],
        ["yesno", [{"StandaloneOutcome": {"side_names": ["yes", "no"]}}, "s", "vote", []]],
        ["child", [{"QuestionOutcome": {"parent": "q"}}, "c", "child", []]],
    ]
    deployer = [t, 1, "name", True, [[h, [u(i + 1)]] for i, h in reversed(list(enumerate(actions)))]]
    outcome = [[[3, "yes"], [4, "no"]], "name", "text", u(3), 0.125]
    question = ["Question", "Prompt", 2, [4, 3], [2]]
    tracker = [
        1, 2, 0.5, True, 3, 4, True, 5, 6, 7, 8, 9, 10, True, [templates],
        pair(u(6), deployer), [3, 2, 1], [[4, 3], [2, 1]], pair(2, 1),
        pair(3, outcome), pair(1, question),
    ]
    token = [
        u(1), ["ABC", 4, 7], [1, 7], t, 20000, 4, [u(2), -3], "name", 5,
        [u(3), u(2)], 8, [u(4)], [t, "art", "project", "test", ["a", "b"]],
    ]
    info = [u(1), u(2), u(3), u(4), True, pair(DAY, 5), 6, pair(DAY, [7, 0.75, 12, False])]
    meta = [
        [[[1, 2], t], [[3, 4]]], [token], pair(v.H("c410") + bytes(range(16)), 4),
        [7, 8], True, pair(3, 1), [4, 2, 3], pair("MOD", u(7)), pair(7, t),
        [5, 3], [[1, "Enabled"], [4, "Disabled"]], tracker, pair(1, info),
        [[u(4), "four"], [u(1), "one"]],
    ]
    account = [pair(1, [10, 20, 30]), pair(DAY, [55, 66]), [70, 80]]
    history = [
        pair(3, [outcome, 0.5, "yes"]), pair(9, 1), pair(1, question[:-1]), [1, 2], [3, 4],
    ]
    return [
        meta, [[u(7), account], [u(5), {}]], pair(DAY, [1, 2]),
        [[4, [pair(u(2), 5), pair(6, 7), [u(9)]]], [2, [[], [], []]]],
        [[2, 9], [1, MAX]], pair(9, 11), 12, [u(2), u(1)], pair(u(9), pair(9, 11)),
        [1, t], [2, 4], [[8, [u(1), -128]], [9, [u(2), 127]]],
        pair(u(5), [3, 1, 2]), history,
    ]


def alternate(v):
    """Distinguish absent members from nil, epoch and empty nested records."""
    u = v.u
    x = basic()
    meta = x[0]
    meta[0] = [[[3, 4]]]
    meta[1] = [
        [None, ["ABC", 255, 0], [], EPOCH, 0, 0, None, None, None, [], 0, []],
        [None, ["EX", 0, 0], [], EPOCH, 0, 1, None, None, None, [], 0, [], {}],
    ]
    meta[11].update(
        dts=pair(u(1), [EPOCH, 0, "", False]),
        ots=pair(1, [[[2, ""], [3, ""]], ""]),
        qts=pair(1, ["", "", 0, []]),
    )
    meta[12] = pair(1, [u(1), u(2), u(3), u(4), False, []])
    x[1] = [
        [u(7), [pair(1, [0, 0, 0]), pair(DAY, [0, 0]), [0, 0]]],
        [u(5), [pair(1, [0, 2, 0]), pair(DAY, [0, 33]), [0, 7]]],
        [u(4), [pair(2, [1, 0, 0]), pair(DAY, [5, 0]), [6, 0]]],
    ]
    x[2] = [[DAY, [0, 0]], ["2024-01-03", [1, 0]], ["2024-01-04", [0, 1]]]
    x[3] = pair(1, [[], []])
    return x


def ordering(v):
    """Descending sequenced maps, unsorted date maps and duplicate queue entries."""
    u = v.u
    x = basic()
    outcome = [[[2, "a"], [1, "b"]], "edge", "", None, -0.0]
    question = ["n", "d", 0, [4, 2]]
    x[0][1] = [[
        None, ["x", 0, 255], [], EPOCH, 0, MAX, None, None, None, [], MAX, [],
        [EPOCH, "", "", "", []],
    ]]
    x[0][5] = pair(1, MAX)
    x[0][11].update(
        fs=v.H("cb7ff8000000000001"),
        tto=[[3, 4], [2, 1]], otq=[[4, 5], [2, 1]],
        ots=[[3, outcome], [1, outcome]], qts=[[3, question], [2, question]],
    )
    x[0][13] = [[u(7), "x"], [u(3), "b"]]
    x[1] = pair(u(2), [pair(1, [MAX, MAX, MAX]), pair(DAY, [MAX, MAX]), [MAX, MAX]])
    x[2] = [
        ["+262142-12-31", [MAX, 1]], ["-262143-01-01", [0, 1]],
        ["0000-02-29", [1, 2]], ["2024-2-1", [0, MAX]],
    ]
    x[6] = MAX
    x[7] = [u(1), u(1)]
    x[9] = [1, EPOCH]
    x[10] = [0, 1]
    x[13] = [
        [[2, [outcome, 1.0, ""]], [1, [outcome, 0.5, "yes"]]],
        [[2, 1], [1, 2]], [[3, question], [2, question]], [3, 5, 2, 5], [3, 7, 1, 7],
    ]
    return x


def mixed(v):
    """Distinguish nil from empty sets and zero amounts in adjacent TokenInfos."""
    x = alternate(v)
    first, second = x[0][1]
    first[11] = None
    second[2] = [1, 3, 1]
    second[7] = "Aß水"
    second[8] = 0
    second[12] = {"n": "🦀"}
    x[0][11]["fs"] = v.H("cbfff0000000000000")
    x[0][11]["ots"].append([2, [[[8, "No"], [7, "Yes"]], "🥧", "é", v.u(3), -1.0]])
    x[0][12][0][1].extend([0, [["2000-01-01", [8, -0.0, 2**63, True]]]])
    return x


def large(v):
    """Supply descending keys beyond the eleven entries of a single tree node."""
    x = basic()
    sequence = list(range(13, 0, -1))
    x[0][6] = sequence
    x[0][9] = [0, 1]
    x[1] = [[v.u(i), {}] for i in sequence]
    x[2] = [[f"2024-01-{i:02}", [i, i + 10]] for i in sequence]
    x[4] = [[i, i + 50] for i in sequence]
    x[7] = [v.u(i) for i in sequence]
    x[8] = [[v.u(i), [[i, 55]]] for i in sequence[:3]]
    x[9] = [0, "1969-12-31T23:59:59.123456789"]
    x[10] = [MAX, MAX]
    return x
