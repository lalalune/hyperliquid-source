"""Independent synthetic visitor inputs for four Exchange vote fields."""


def values(v):
    a, d, s, H, user, time, nil, one, many = v.a, v.d, v.s, v.H, v.u, v.T, v.NIL, v.pair, v.pairs
    false, true, empty = H("c2"), H("c3"), H("90")
    zero, n, m, max_u64 = H("00"), H("03"), H("07"), H("cfffffffffffffffff")
    policy = a([H("ca3f000000"), H("cb8000000000000000")])
    other = a([n, H("00")])
    unit_state = a([s("N"), empty])
    epoch = s("1970-01-01T00:00:00")
    leap = s("1999-12-31T23:59:60.123456789")

    def digest(i):
        return H("c420") + bytes([i]) * 32

    def case(tag, payload):
        return d([(s(tag), payload)])

    def resolved(payload):
        return case("Q", payload)

    def record(name, hsc, rows):
        return a([s(name), hsc, rows])

    def global_votes(state, name="vtg"):
        return record(name, nil, one(nil, state))

    def members(p, q):
        return a([one(p, nil), one(q, nil)])

    def action(name="v", stake=empty, state=empty, reached=false, t=time):
        return a([t, record(name, policy, state), reached, a([stake, H("ca3f800000")])])

    def l1(rows, active=true):
        return a([H("920005"), many(rows), active, other])

    def token():
        return a([H("ce00010000"), user(1), user(2), user(3), user(4)])

    def signature(name, variant):
        if variant:
            sig = a([digest(0), digest(255), H("ccff")])
            k = digest(0xAB)
            values = one(k, a([one(digest(4), sig), empty]))
            return a([
                record(name, other, one(max_u64, a([s("N"), values]))),
                empty, zero, one(zero, a([epoch])), H("cb8000000000000000"), a([false, nil]),
            ])
        sig = a([digest(3), digest(4), H("1b")])
        short = a([s("0xa"), s("0x1234"), H("00")])
        k = digest(5)
        sets = a([one(digest(9), sig), one(user(7), short)])
        state = a([resolved(k), one(k, sets)])
        quorum = a([k, one(user(2), short), one(user(3), sig)])
        return a([
            record(name, policy, many([(m, state), (n, unit_state)])),
            many([(m, quorum), (n, a([digest(8), empty, empty]))]),
            H("cd0100"), many([(m, a([time])), (n, a([leap]))]), n, a([true, digest(1)]),
        ])

    first = case("A", a([user(2), true]))
    votes = many([(first, members(digest(7), user(6))), (s("t"), a([empty, empty]))])
    settled = one(nil, a([resolved(nil), one(nil, members(user(2), user(3)))]))
    settlement = action("v", many([(user(4), n), (user(1), max_u64)]), settled, true, leap)
    return {
        "populated": {
            32: global_votes(a([resolved(first), votes])),
            39: l1([(case("Q", a([user(4), true])), settlement), (case("D", s("1.5")), action())]),
            56: signature("lhvt", False),
            57: signature("advt", False),
        },
        "alternate": {
            32: global_votes(a([s("N"), one(case("b", max_u64), members(digest(2), user(1)))]), "é"),
            39: l1([(case("E", token()), action("alt", empty, one(nil, unit_state), false, epoch))], false),
            56: signature("L", True),
            57: signature("A", True),
        },
    }


def actions(v):
    """Second inputs for nested action branches, including non-empty collections."""
    a, d, s, H, u, nil, pair, many = v.a, v.d, v.s, v.H, v.u, v.NIL, v.pair, v.pairs
    no, yes = H("c2"), H("c3")
    n, m, q, text, desc, rate = H("03"), H("07"), H("0b"), s("T"), s("d"), s("1.5")
    digest = H("c420") + b"\xab" * 32
    change = a([s("a"), m, rate, no, yes])
    node_ip = d([(s("Ip"), H("947f000001"))])

    def tag(k, x):
        return d([(s(k), x)])

    def tags(options):
        return [tag(k, x) if x is not None else s(k) for k, x in options]

    names = a([text, desc])
    sides = a([s("x"), s("y")])
    args = a([n, names, sides])
    settled = a([n, rate, desc, names, sides])
    instance = a([text, pair(desc, text)])
    priced = a([text, pair(desc, text), rate])
    template = a([text, s("question"), names, pair(desc, s("dateTime"))])
    child = a([desc, tag("questionOutcome", a([text])), names, pair(desc, s("hlPerp"))])
    outcome = [
        ("registerTokensAndStandaloneOutcome", args),
        ("registerTokensAndQuestion", a([m, names, names, a([sides])])),
        ("settleOutcome", settled),
        ("settleQuestion2", a([m, a([settled]), names])),
        ("changeOutcomeDescription", a([m, desc])),
        ("registerAndAssociateNamedOutcome", a([m, args])),
        ("changeQuestionDescription", a([m, desc])),
        ("registerTemplate", a([text, tag("standaloneOutcome", a([sides])), names, pair(desc, s("uInt"))])),
        ("registerTemplateGroup", a([template, a([child])])),
        ("registerStandaloneOutcomeFromTemplate", priced),
        ("registerQuestionFromTemplate", a([priced, a([instance])])),
        ("registerAndAssociateNamedOutcomeFromTemplate", a([n, instance])),
        ("setSubDeployers", a([a([s("settleQuestion"), u(1), yes])])),
    ]
    validator = [
        ("D", rate), ("Q", a([u(1), yes])), ("C", a([text, u(2)])),
        ("P", a([desc, no])), ("G", a([text, yes])), ("O", tags(outcome)[4]),
        ("E", a([m, u(1), u(2), u(3), u(4)])),
    ]
    common = a([u(1), yes])
    cb = pair(text, yes)
    cs = pair(text, desc)
    contract = [("l", a([u(2)])), ("L", yes), ("i", pair(u(1), n)), ("d", None), ("b", None), ("o", no)]
    curve = a([rate, text, rate, desc])
    bole = [
        ("e", yes), ("r", a([m, rate, curve, n, nil, q, nil, rate, nil])), ("b", rate),
        ("btp", a([m, rate, nil, q])), ("P", yes), ("Ps", no), ("mu", no), ("f", text),
        ("t", a([u(1), a([s("supply"), n, rate])])), ("dp", yes), ("du", no), ("pmv", n),
        ("pma", n), ("pmu", m), ("rl", a([nil, m, n, q, nil, m, q])),
        ("mbs", q), ("adl", a([m, n])), ("ri", a([m, no])),
    ]
    global_actions = [
        ("a", text), ("b", n), ("c", pair(text, m)), ("d", text), ("e", m), ("f", desc),
        ("g", a([text, a([a([m, q])])])), ("h", pair(text, n)), ("j", pair(desc, m)),
        ("k", yes), ("l", a([q, n])), ("m", m), ("n", cb), ("o", m), ("p", cb), ("q", q),
        ("r", pair(digest, yes)), ("s", pair(u(2), no)), ("t", None), ("u", cs), ("v", cs),
        ("w", cs), ("x", a([q, n])), ("y", no), ("z", text),
        ("A", common), ("B", a([u(2), n])), ("C", common), ("D", common), ("E", yes),
        ("F", a([s("H"), tag("E", a([n, m, nil, q]))])), ("G", m),
        ("H", a([u(1), rate, nil, q, nil, yes, no, yes, s("U")])),
        ("I", a([q, yes])), ("J", a([text, m, rate, q, s("strictIsolated")])),
        ("K", a([text, n, u(3)])), ("L", a([n, a([u(1)]), a([u(2)])])), ("M", common),
        ("N", a([m, nil])), ("O", a([s("unregister"), u(3)])), ("P", None),
        ("Q", n), ("R", a([m, rate, text])), ("S", a([u(3)])), ("T", q), ("W", m),
        ("X", n), ("Y", no), ("Z", common), ("aa", a([node_ip, yes])), ("bb", m),
        ("cc", n), ("dd", a([text, m])), ("ee", no), ("ff", text), ("gg", a([yes, m])),
        ("hh", common), ("ii", yes), ("jj", q), ("kk", m), ("mm", n), ("nn", a([n, yes])),
        ("oo", no), ("pp", yes), ("qq", a([text, n, m])), ("rr", a([nil, m])),
        ("ss", a([text, n])), ("tt", a([nil, q])), ("uu", a([text, q])),
        ("vv", no), ("ww", pair(n, yes)), ("xx", pair(q, no)), ("yy", a([m, n, yes])),
        ("zz", yes), ("AA", no), ("BB", tags(contract)[0]), ("CC", no), ("DD", tags(bole)[0]),
        ("EE", yes), ("FF", None), ("HH", a([s("e"), rate, nil, q])), ("II", a([rate])),
        ("JJ", s("reduceOnly")), ("KK", no), ("LL", tags(outcome)[2]), ("OO", text),
        ("PP", tag("P", a([q]))), ("QQ", a([text, desc, rate, nil, yes, text, n, no, nil])),
        ("RR", n), ("TT", a([change, pair(text, change), many([(s("nativePx"), change), (s("usdtUsdcPx"), change)])])),
        ("UU", a([m, n, nil, m, nil, q, m, yes])), ("VV", yes), ("WW", pair(u(4), no)),
        ("XX", a([s("v"), rate, desc])), ("YY", tags(validator)[1]), ("ZZ", text),
        ("aaa", a([rate, nil])), ("bbb", a([rate])), ("ccc", a([rate])),
        ("fff", tag("c", a([n, q]))), ("ggg", pair(text, nil)), ("hhh", text),
        ("iii", pair(text, desc)), ("jjj", no), ("kkk", s("e")), ("lll", a([m, yes])),
        ("mmm", tag("m", n)), ("nnn", n), ("ooo", n), ("ppp", pair(text, nil)),
        ("qqq", a([m, n])), ("rrr", no), ("sss", yes), ("ttt", None),
    ]
    def keys(prefix, opts, wrapper=None):
        for (key, _), payload in zip(opts, tags(opts), strict=True):
            yield prefix + "-" + key, tag(wrapper, payload) if wrapper else payload
    yield from keys("global", global_actions)
    yield from keys("val", validator, "YY")
    yield from keys("out", outcome, "LL")
    yield from keys("usdc", contract, "BB")
    yield from keys("bole", bole, "DD")

    # Alternate payloads of nested tagged types.
    profile = a([node_ip, text, desc, no, m, u(1)])
    more = {
        "register": ("O", a([tag("register", a([profile, yes, q])), u(1)])),
        "change-profile": ("O", a([tag("changeProfile", a([node_ip, text, desc, yes, no, m, u(2)])), u(1)])),
        "auction-disabled": ("F", a([s("R"), s("D")])),
        "auction-optional": ("F", a([s("S"), tag("E", a([nil, nil, nil, m]))])),
        "priority-disabled": ("PP", tag("G", s("D"))),
        "priority-enabled": ("PP", tag("G", tag("E", a([m, a([nil, n, q, m])])))),
        "vault-down": ("H", a([u(2), nil, rate, nil, m, nil, nil, no, s("D")])),
        "transfer": ("fff", s("b")),
        "normal": ("J", a([text, n, rate, m, s("normal")])),
        "no-cross": ("J", a([text, n, rate, m, s("noCross")])),
        "margin-on": ("JJ", s("enabled")),
        "margin-off": ("JJ", s("disabled")),
        "mode-n": ("kkk", s("n")),
        "mode-t": ("mmm", s("t")),
        "hh-x": ("HH", a([s("x"), nil, rate, nil])),
        "hh-d": ("HH", a([s("d"), nil, nil, n])),
        "oracle-e": ("TT", a([a([s("e"), nil, nil, nil, nil]), H("90"), H("90")])),
        "oracle-d": ("TT", a([a([s("d"), m, rate, yes, no]), H("90"), H("90")])),
        "none": ("YY", nil),
        "no-window": ("qqq", nil),
        "nil-b": ("DD", tag("b", nil)),
    }
    for kind in ("d", "l", "a"):
        more["quorum-" + kind] = ("XX", a([s(kind), rate, desc]))
    for kind in ("borrow", "repay", "withdraw"):
        more["amount-" + kind] = ("DD", tag("t", a([u(1), a([s(kind), m, nil])])))
    for kind in ("date", "string", "shortString", "uDecimal"):
        payload = a([text, s("question"), names, pair(desc, s(kind))])
        more["hint-" + kind] = ("LL", tag("registerTemplate", payload))
    for kind in (
        "registerAndAssociateNamedOutcomeFromTemplate", "registerQuestionFromTemplate",
        "registerStandaloneOutcomeFromTemplate", "settleOutcome",
    ):
        more["sub-" + kind] = ("LL", tag("setSubDeployers", a([a([s(kind), u(2), no])])))
    for key, (tag_name, data) in more.items():
        yield "more-" + key, tag(tag_name, data)


def variants(v):
    """Drive the key enum through the real map, separately from qst payloads."""
    a, s, H, nil, pair, pairs = v.a, v.s, v.H, v.NIL, v.pair, v.pairs
    empty = H("90")
    nested = list(actions(v))
    for name, action in nested:
        yield name, 32, global_vote(v, action)
    # The payload of YY is a validator key. Visit those seven keys, including
    # all 13 operations of key O, through slot 39 as well.
    tracker = a([s("validator"), H("920001"), empty])
    state = a([v.T, tracker, H("c2"), a([empty, H("00")])])
    for name, value in nested:
        if name.startswith("val-"):
            assert value.startswith(H("81") + s("YY"))
            key = value[4:]
        elif name.startswith("out-"):
            assert value.startswith(H("81") + s("LL"))
            key = v.d([(s("O"), value[4:])])
        else:
            continue
        yield "key-" + name, 39, a([H("920001"), pair(key, state), H("c3"), H("920102")])
    # Reverse mixed keys to expose the ordering independently of qst.
    globals_ = [value for name, value in nested if name.startswith("global-")]
    for i in range(0, len(globals_), 8):
        seq = globals_[i:i + 8]
        votes = pairs([(value, a([empty, empty])) for value in reversed(seq)])
        yield "ordered-%03d" % i, 32, a([s("vtg"), nil, pair(nil, a([s("N"), votes]))])
    yield "empty-global", 32, a([s(""), nil, empty])
    yield "empty-validator", 39, a([H("920001"), empty, H("c2"), H("920102")])
    for i in (56, 57):
        yield "empty-%d" % i, i, a([tracker, empty, H("00"), empty, H("00"), a([H("c2"), nil])])


def global_vote(v, value):
    return v.a([v.s("vtg"), v.NIL, v.pair(v.NIL, v.a([v.d([(v.s("Q"), value)]), v.H("90")]))])


def boundaries(v):
    """Probe the reader at each observed width and nonzero boundary."""
    a, s, H, nil, pair = v.a, v.s, v.H, v.NIL, v.pair
    n, yes, key = H("01"), H("c3"), s("T")

    def tag(k, val):
        return v.d([(s(k), val)])

    checks = {
        "g": ("positive-byte", lambda x: a([key, a([a([n, x])])])),
        "h": ("positive-u32", lambda x: pair(key, x)),
        "j": ("byte", lambda x: pair(key, x)),
        "l": ("u32", lambda x: a([x])),
        "o": ("positive", lambda x: x),
        "x": ("u64", lambda x: a([x])),
        "B": ("u32", lambda x: a([v.u(1), x])),
        "F": ("positive", lambda x: a([s("H"), tag("E", a([x, n, nil, n]))])),
        "I": ("u32", lambda x: a([x, yes])),
        "J": ("positive-u32", lambda x: a([key, n, key, x, s("normal")])),
        "J.sz": ("byte", lambda x: a([key, x, key, n, s("normal")])),
        "N": ("positive", lambda x: a([x, nil])),
        "N.j": ("positive", lambda x: a([nil, x])),
        "bb": ("positive", lambda x: x),
        "gg": ("positive", lambda x: a([yes, x])),
        "jj": ("positive-byte", lambda x: x),
        "tt": ("positive", lambda x: a([key, x])),
        "yy": ("byte", lambda x: a([x, n, yes])),
        "PP": ("positive", lambda x: tag("G", tag("E", a([x, a([nil, nil, nil, n])])))),
        "ooo": ("positive", lambda x: x),
        "qqq": ("positive", lambda x: a([n, x])),
    }
    for i in (2, 4, 6):
        def limits(value, i=i):
            return tag("rl", a([nil] * i + [value] + [nil] * (6 - i)))
        checks["DD.rl%s" % i] = ("positive", limits)
    for label, (kind, make) in checks.items():
        for j, raw in enumerate(("00", "01", "ccff", "cd0100", "ceffffffff", "cf0000000100000000", "cfffffffffffffffff")):
            val = H(raw)
            fail = ((kind.startswith("positive") and j == 0) or (kind.endswith("byte") and j >= 3)
                    or (kind.endswith("u32") and j >= 5))
            yield "bound-%s-%d" % (label, j), global_vote(v, tag(label.split(".")[0], make(val))), fail


def controls(v, examples):
    a, s, H, nil, pair = v.a, v.s, v.H, v.NIL, v.pair
    empty, true = H("90"), H("c3")
    row = a([s("N"), empty])
    # Original alternatives tried before recovering the writer's spelling.
    for label, value in (
        ("auction-D-with-fields", v.d([(s("F"), a([s("H"), v.d([(s("D"), H("9403040506"))])]))])),
        ("ip-string", v.d([(s("aa"), a([v.d([(s("Ip"), s("127.0.0.1"))]), true]))])),
        ("reference-index", v.d([(s("TT"), a([H("95c0c0c0c0c0"), empty, pair(H("07"), H("95c0c0c0c0c0"))]))])),
        ("bole-numeric-b", v.d([(s("DD"), v.d([(s("b"), H("03"))]))])),
        ("unknown-action", s("not-an-action")),
    ):
        yield label, 32, global_vote(v, value)
    yield "duplicate-unit", 32, a([s("v"), nil, v.pairs([(nil, row), (nil, row)])])
    yield "numeric-unit", 32, a([s("v"), nil, pair(H("00"), row)])
    yield "zero-guard", 39, a([H("920000"), empty, true, H("920102")])
    yield "unknown-key", 39, a([H("920001"), pair(s("x"), nil), true, H("920102")])
    for i in (56, 57):
        value = examples["alternate"][i]
        for label, old, new in (
            ("duration", H("cb8000000000000000"), H("cbbff0000000000000")),
            ("wide-v", H("ccff"), H("cd0100")),
            ("short-digest", H("c420") + bytes([0xab]) * 32, H("c41f") + bytes([0xab]) * 31),
            ("bad-word", H("c420") + bytes(32), s("0xabcgf")),
        ):
            assert value.count(old) == 1
            yield label + "-%d" % i, i, value.replace(old, new)


def corrupt_named(v, files, variants):
    """Change one nested field while retaining its named enclosing maps."""
    H, s = v.H, v.s
    for i in (32, 39, 56, 57):
        value = files[f"alternate-{i}.rmp"]
        if i == 32:
            changes = [
                ("non-unit", H("9192c082a3717374"), H("91920082a3717374")),
                ("bad-resolution", s("qst") + s("N"), s("qst") + s("X")),
                ("unknown-action", H("81a162cf"), H("81a169cf")),
                ("wrong-policy", s("hsc") + H("90"), s("hsc") + H("c3")),
            ]
        elif i == 39:
            changes = [
                ("zero-guard", s("bucket_millis") + H("05"), s("bucket_millis") + H("00")),
                ("unknown-key", H("81a14585"), H("81a15a85")),
                ("active-as-number", s("active") + H("c2"), s("active") + H("00")),
            ]
        else:
            changes = [
                ("short-word", s("0x0"), s("0xg")),
                ("short-digest", s("0x" + "ab" * 32), s("0x" + "ab" * 31)),
                ("wide-v", s("v") + H("ccff"), s("v") + H("cd0100")),
                ("negative-adu", s("adu") + H("cb8000000000000000"), s("adu") + H("ff")),
            ]
        for label, old, new in changes:
            assert value.count(old) == 1
            yield f"named-{label}-{i}", i, value.replace(old, new)
    # Locate the varying integer in the *writer* output by contrasting
    # the 1 and 255 cases. Inject refused widths in that same position.
    bounds = {name: H(data) for name, _, _, data in variants if name.startswith("bound-")}
    integers = ("00", "01", "ccff", "cd0100", "ceffffffff", "cf0000000100000000", "cfffffffffffffffff")
    for name, _, fail in boundaries(v):
        if fail:
            prefix, index = name.rsplit("-", 1)
            small, large = bounds[prefix + "-1"], bounds[prefix + "-2"]
            loc = next(j for j, (x, y) in enumerate(zip(small, large)) if x != y)
            assert small[loc] == 1 and small[:loc] + H("ccff") + small[loc + 1:] == large
            yield "named-" + name, 32, small[:loc] + H(integers[int(index)]) + small[loc + 1:]
