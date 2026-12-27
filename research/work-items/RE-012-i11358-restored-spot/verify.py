"""Follow #115 spot balances through ordinary and due cancellations."""
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORDERS = ROOT / "research/work-items/RE-012-i11358-state-file-cancels"
sys.path.insert(0, str(ORDERS))
import orders115 as o  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def render(image, change=False):
    raw = (ORDERS / "orders.rmp").read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         "db10d82fe39d0f03866a2fa0e1ea9ed60cc51c90b5a7fad99e3656f3a08df63c", "orders fixture")
    if change:
        # Control on the unrelated balance with all three words present.
        state = o.mp.load(raw)
        accounts = dict(state["exchange"]["locus"]["scl"]["user_states"])
        unrelated = accounts["0x" + "07"*20]
        row = dict(unrelated["b"])[1]
        need(row["e"] == 30, "entry fixture")
        row.put("e", 31)
        raw = o.mp.dump(state)
    world = o.live.Live(image, o.live.Loaded(image, raw))
    need(world.file() == raw, "checkpoint round trip")
    lines = ["stage\tuser\ttoken\tname\twei_decimals\ttotal\thold\tentry"]

    def snapshot(stage):
        spot = o.mp.load(world.file())["exchange"]["locus"]["scl"]
        tokens = [row["spec"] for row in spot["meta"]["token_infos"]]
        for address, row in spot["user_states"]:
            for asset, balance in row.get("b", []):
                spec = tokens[asset]
                fields = (stage, address, asset, spec["name"], spec["weiDecimals"],
                          balance.get("t", 0), balance.get("h", 0), balance.get("e", 0))
                lines.append("\t".join(map(str, fields)))

    snapshot("start")
    when = o.T0 + 1000
    o.clock(world, when)
    need(o.run(world, "B", when, "cloid", ["10000:1"]) == "rows 0x1a2", "cloid cancellation")
    snapshot("cloid")
    o.clock(world, when+1000)
    world.call(0x2BF9910, (world.S, world.new(20, o.NAMES["A"]), 2, 0, 15, 0))
    snapshot("due")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    files = [HERE / f for f in ("README.md", "balances.tsv", "offline.log", "verify.py")]
    manifest = "".join(
        f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(ROOT).as_posix()}\n"
        for f in files
    )
    need((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "evidence manifest")
    image = o.live.x.load_image(expected=SHA)
    table = render(image)
    need((HERE / "balances.tsv").read_bytes() == table.encode(), "spot projections differ")
    rows = table.splitlines()[1:]
    need(len(rows) == 33, "snapshot sizes")
    print("33 balances matched at start, after client-ID cancel and after scheduled removal")
    altered = render(image, True).splitlines()[1:]
    need(len(altered) == len(rows), "changed row count")
    diff = [(a.split("\t"), b.split("\t")) for a, b in zip(rows, altered) if a != b]
    need([a[0] for a, _ in diff] == ["start", "cloid", "due"], "entry control")
    for a, b in diff:
        need(a[:-1] == b[:-1] and a[1] == "0x"+"07"*20 and (a[-1], b[-1]) == ("30", "31"),
             "unexpected entry change")
    print("entry control: 30 -> 31 affected one balance in each snapshot")
