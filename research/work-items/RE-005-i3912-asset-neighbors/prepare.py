"""Reuse the MIT #3912 register-asset2 harness. Only request.rs is a measured type."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-005-i3912-register-asset2-content" / "src"


def profile(dest, kind):
    # The extra uses are roots for generation of shared serde methods. None is a wire claim.
    src = {k.stem: k.read_text() for k in sorted(BASE.glob("*.rs"))}
    src["deploy"] = src["deploy"].replace(
        "pub asset_request: RegisterAssetRequest2,", "pub asset_request: RegisterAssetRequest,"
    ).replace("request: RegisterAssetRequest2 }", "request: RegisterAssetRequest }")
    peer, _ = src["register"].split("/// Second user", 1)
    if kind == "json":
        # Distinct types for the peer's first/third fields allow both helpers to inline.
        peer = peer.replace("coin: UnvalidatedString,", "coin: UnvalidatedCollection<String>,").replace(
            "oracle_px: Unvalidated<DecimalString>,", "oracle_px: DecimalString,"
        )
        src["main"] = src["main"].replace("rmp_serde::to_vec_named", "serde_json::to_vec_pretty").replace(
            "rmp_serde::to_vec", "serde_json::to_vec"
        ).replace("Request2: 0 1 2 3 4", "Request2: 0 1 2 3").replace(
            "MarginMode: 0 1 2 3 4 5 6 7 8 9", "MarginMode: 0 1 2 3 4 5 6 7"
        )
        # Keep the call fallible at the caller. Outlining affects a transitive callee only.
        decl = "pub struct MarginTableId(pub u32);"
        src["wrap"] = src["wrap"].replace("#[derive(Serialize)]\n"+decl, decl+"""
impl Serialize for MarginTableId {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_newtype_struct("MarginTableId", &self.0)
    }
}""")
    src["register"] = peer + (HERE / "request.rs").read_text()
    dest.mkdir()
    for name, data in src.items():
        (dest / (name+".rs")).write_text(data)


if __name__ == "__main__":
    for fmt in ("json", "rmp"):
        profile(Path(sys.argv[1]) / fmt, fmt)
