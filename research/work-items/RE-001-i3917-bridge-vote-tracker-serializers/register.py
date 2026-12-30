"""Add or refresh this packet windows in research/byte-windows/fp-bridge.json and pin its evidence."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300
BASIS = "Complete .eh_frame FDE; every RELA field destination read from the target is checked against an FDE start or an equal .rodata literal; the shared rmp and rmp-serde callees bind to the same destination in all bodies and each body has its own collect_seq destination"
KIND = "Rust 1.95.0 probe: serde-derived VoteTrackerInner and UniqueKeyState (name, unit-struct hsc, i: L1Map from a separate base crate, collect_seq over an identity-mapped L1Iter) on rmp-serde 1.3.0 with the rmp 0.8.15 writers and (except for the H256 and WithdrawalVote bodies, built without that patch) rmp-serde serialize_newtype_variant kept out of line (and rmp-serde serialize_f64 out of line in both patched builds) (the five bodies serialized into the owned-Vec unknown-length buffer come from the same build with no rmp patch: the target inlines the writers there); rlib linked into a bin with thin LTO, post-LTO unlinked object; K and V are size-only stand-ins"
WINDOWS = [
    ("withdrawal_row104_a", "node115-i3917-bridge-vote-tracker-ser-3683980",
     "Bridge2 VoteTrackerInner MessagePack serialize (name, hsc, i), 104-byte L1Map rows, 0x3683980"),
    ("withdrawal_row104_b", "node115-i3917-bridge-vote-tracker-ser-3683bd0",
     "Bridge2 VoteTrackerInner MessagePack serialize (name, hsc, i), 104-byte L1Map rows, 0x3683bd0"),
    ("validator_set_row48_a", "node115-i3917-bridge-vote-tracker-ser-36842c0",
     "Bridge2 VoteTrackerInner MessagePack serialize (name, hsc, i), 48-byte L1Map rows, 0x36842c0"),
    ("validator_set_row48_b", "node115-i3917-bridge-vote-tracker-ser-3685e30",
     "Bridge2 VoteTrackerInner MessagePack serialize (name, hsc, i), 48-byte L1Map rows, 0x3685e30"),
    ("validator_set_votes_sig", "node115-i3917-bridge-vote-key-state-ser-36811f0",
     "Bridge2 UniqueKeyState MessagePack serialize (qst: QuorumStatus Q(())/N, vts: L1Map), signature ValueState rows, 0x36811f0"),
    ("validator_set_votes_unit", "node115-i3917-bridge-vote-key-state-ser-367ee80",
     "Bridge2 UniqueKeyState MessagePack serialize (qst: QuorumStatus Q(())/N, vts: L1Map), unit ValueState rows, 0x367ee80"),
    ("withdrawal_votes_h256", "node115-i3917-bridge-vote-key-state-ser-367e750",
     "Bridge2 UniqueKeyState MessagePack serialize (qst: QuorumStatus Q(H256 hex)/N, vts: L1Map), withdrawal tracker, 0x367e750"),
    ("withdrawal_votes_struct", "node115-i3917-bridge-vote-key-state-ser-3680740",
     "Bridge2 UniqueKeyState MessagePack serialize (qst: QuorumStatus Q(WithdrawalVote)/N, vts: L1Map), withdrawal tracker, 0x3680740"),
    ("withdrawal_vote", "node115-i3917-bridge-withdrawal-vote-ser-44d6240",
     "Bridge2 withdrawal vote value MessagePack serialize (destination: H160 hex, usd: u64), 0x44d6240"),
    ("buffered_votes_struct", "node115-i3917-bridge-vote-key-state-buf-ser-3681900",
     "Bridge2 UniqueKeyState MessagePack serialize into the rmp-serde unknown-length buffer (qst: QuorumStatus Q(WithdrawalVote)/N, vts: L1Map), withdrawal tracker, 0x3681900"),
    ("buffered_votes_h256", "node115-i3917-bridge-vote-key-state-buf-ser-367fc60",
     "Bridge2 UniqueKeyState MessagePack serialize into the rmp-serde unknown-length buffer (qst: QuorumStatus Q(H256 hex)/N, vts: L1Map), withdrawal tracker, 0x367fc60"),
    ("buffered_votes_sig", "node115-i3917-bridge-vote-key-state-buf-ser-367f3a0",
     "Bridge2 UniqueKeyState MessagePack serialize into the rmp-serde unknown-length buffer (qst: QuorumStatus Q(())/N, vts: L1Map), signature ValueState rows, 0x367f3a0"),
    ("buffered_votes_unit", "node115-i3917-bridge-vote-key-state-buf-ser-367d400",
     "Bridge2 UniqueKeyState MessagePack serialize into the rmp-serde unknown-length buffer (qst: QuorumStatus Q(())/N, vts: L1Map), unit ValueState rows, 0x367d400"),
    ("buffered_vote", "node115-i3917-bridge-withdrawal-vote-buf-ser-44d5d30",
     "Bridge2 withdrawal vote value MessagePack serialize into the rmp-serde unknown-length buffer (destination: H160 hex, usd: u64), 0x44d5d30"),
    ("hsc_policy", "node115-i3917-bridge-vote-tracker-hsc-ser-420ccf0",
     "Bridge2 vote-tracker hsc policy MessagePack serialize (q: f64, i: f64), 0x420ccf0"),
    ("deposit_row136", "node115-i3917-bridge-vote-tracker-ser-3685970",
     "Bridge2 VoteTrackerInner MessagePack serialize (name, hsc: two-f64 policy q/i, i), 136-byte L1Map rows, 0x3685970"),
    ("deposit_votes_struct", "node115-i3917-bridge-vote-key-state-ser-3682ea0",
     "Bridge2 UniqueKeyState MessagePack serialize (qst: QuorumStatus Q(user/usd vote)/N, vts: L1Map), 0x3682ea0"),
    ("deposit_vote", "node115-i3917-bridge-user-usd-vote-ser-44d39a0",
     "Bridge2 vote value MessagePack serialize (user: H160 hex, usd: u64), 0x44d39a0"),
    ("buffered_deposit_votes_struct", "node115-i3917-bridge-vote-key-state-buf-ser-3680340",
     "Bridge2 UniqueKeyState MessagePack serialize into the rmp-serde unknown-length buffer (qst: QuorumStatus Q(user/usd vote)/N, vts: L1Map), 0x3680340"),
    ("buffered_deposit_vote", "node115-i3917-bridge-user-usd-vote-buf-ser-44d3ae0",
     "Bridge2 vote value MessagePack serialize into the rmp-serde unknown-length buffer (user: H160 hex, usd: u64), 0x44d3ae0"),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def window(image, records, name, wid, label):
    rec = records["probe"][name]
    start, end = int(rec["start"], 16), int(rec["end"], 16)
    body = (HERE / (name + ".o.bin")).read_bytes()
    target = image[TEXT_OFF + start - TEXT_VA:TEXT_OFF + end - TEXT_VA]
    source = dict(path=REL + "/" + name + ".o.bin", encoding="binary", offset=0, length=end - start, body_sha256=sha(body))
    relocations = dict(path=REL + "/records.json", pointer=["probe", name, "relocations"])
    return dict(id=wid, label=label, component="bridge", target="node115", start=start, end=end,
                target_body_sha256=sha(target), source=source, source_kind=KIND, boundary_basis=BASIS,
                evidence=REL + "/records.json", relocations=relocations)


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    records = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    shard_path = ROOT / "research/byte-windows/fp-bridge.json"
    shard = json.loads(shard_path.read_text(encoding="utf-8"))
    ids = [w[1] for w in WINDOWS]
    keep = [w for w in shard["windows"] if w["id"] not in ids]
    new = [window(image, records, *w) for w in WINDOWS]
    for w in keep:
        for n in new:
            assert not (w["start"] < n["end"] and n["start"] < w["end"]), w["id"]
    shard["windows"] = keep + new
    shard_path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for name in ["records.json"] + [w[0] + ".o.bin" for w in WINDOWS]:
        index["evidence_sha256"][REL + "/" + name] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
