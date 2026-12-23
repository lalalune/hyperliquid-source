"""Select the real EVM record and test a bitwise duration payload with unchanged wire type."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()


def replace(before, after):
    global source
    if source.count(before) != 1:
        raise ValueError("state source changed")
    source = source.replace(before, after)


replace("pub hyper_evm: HyperEvmStandIn,", "pub hyper_evm: alt_evm_decode::HyperEvm,")
replace("#[inline(always)]\nfn no_pt()", "#[inline]\nfn no_pt()")
if sys.argv[2] == "bits":
    replace("half_life: Option<Duration>", "half_life: Option<HalfLife>")
    replace("fn thousand()", '''#[derive(De)]
#[serde(from = "Duration")]
pub struct HalfLife(u64);

impl From<Duration> for HalfLife {
    fn from(d: Duration) -> Self {
        Self(d.0.to_bits())
    }
}

fn thousand()''')
elif sys.argv[2] != "duration":
    raise ValueError("unknown duration control")
path.write_text(source)
