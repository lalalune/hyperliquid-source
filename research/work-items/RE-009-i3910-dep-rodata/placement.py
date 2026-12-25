"""Predict placement using adjacent data and disjoint context, without consuming any code."""
from collections import Counter


def require(ok, why):
    if not ok:
        raise ValueError(why)


def place(rodata, base, anchors, values):
    result = {}

    def end(key):
        row = anchors[key]
        return row["address"] + row["size"]

    def begin(key):
        return anchors[key]["address"]

    def store(role, pos, basis, next_at=None):
        require(role not in result, "duplicate role")
        stop = pos + len(values[role.split("/")[0]])
        require(next_at is None or stop == next_at, "bounding neighbors disagree")
        result[role] = (pos, basis)
        return stop

    def after(role, left, right=None):
        store(role, end(left), [left, "end"] + ([right, "start"] if right else []),
              begin(right) if right else None)

    def before(role, right):
        store(role, begin(right) - len(values[role.split("/")[0]]), [right, "start"])

    def unique(text):
        require(rodata.count(text) == 1, "ambiguous or missing context")
        return base + rodata.index(text)

    after("uppercase", "node115-i11363-dobj-w1-451520", "node115-i11363-dobj-w1-451540")
    after("nul", "node115-i11363-dobj-w1-464a79")
    after("once/0", "node115-decoder-switch-481360")
    after("once/1", "node115-elf-layout-w5-jt-48155c")
    after("engine", "node115-rust-literal-5f4043", "node115-i11363-dobj-w1-5f419e")
    before("utf8", "node115-i11363-dobj-w1-5f449a")
    before("once/2", "node115-rust-literal-5f7437")

    context = b"eth_latestBlockNumberassertion failed: !data.is_null()"
    store("options/0", unique(context)+len(context), [context.decode(), "end"])
    left, ping = "node115-vaults-literal2-604e06", b"conn.ping_pong"
    require(rodata.startswith(ping, end(left)-base), "disjoint Tokio predecessor")
    store("twice", end(left)+len(ping), [left, ping.decode(), "end"])

    before("lengths", "node115-rust-literal-797998")
    after("options/1", "node115-vaults-literal-7bd730", "node115-storage-family-link-7bd7da")
    after("once/3", "node115-storage-family-link-7bd805")
    context = b"ClientBlock::hash_quorumClientBlock::compute_abci_greeting"
    store("once/4", unique(context)-len(values["once"]), [context.decode(), "start"])
    after("once/5", "elf-data-core-dec24-w1-section-92ae0b")
    after("once/6", "node115-serialization-diagnostics-938568")

    # The five consecutive diagnostics are the selected shlex input sections
    # in increasing anonymous symbol order. Reverse-pack from the next object.
    right = "node115-i11363-dobj-w1-94728d"
    pos = begin(right)
    for key in ("suffix", "empty", "unreachable", "display", "mid"):
        pos -= len(values[key])
        store(key, pos, [right, "start", "shlex order"])
    require(Counter(k.split("/")[0] for k in result)
            == Counter({k: 7 if k == "once" else 2 if k == "options" else 1 for k in values}),
            "role multiplicities")
    return result
