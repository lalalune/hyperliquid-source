"""build.py WORK [--control]: build the clearinghouse state harness for the drop_in_place::<Clearinghouse> census.

Starts from the prepare() of RE-001-i3929-rust-core-p06-userstates-drop (RE-008 state harness, #115 field orders of
UserStates and Oracle, IntoIter pins), then makes two more edits:
  HIP3: the Hip3 variant of MainOrHip3 takes the layout of the dex::MainOrHip3 whose drop glue matches #115 0x3025900
        (RE-007-node115-dex-registry-identity-batch-12): limits, Box<Hip3Schema>, state, backstop state, Option<StarState>,
        df (pair map of per-perp deployer fee state).
  PINS: take the address of the IntoIter::next of the Clearinghouse maps BTreeSet<Perp> (halted_assets) and
        BTreeMap<Date, AddCrossScaledVlm> (daily_exchange_scaled_and_raw_vlms), so their BTreeMap drops are inlined
        around a shared dying_next, as in #115.
--control skips both edits (negative control: the RE-008 layout).
"""
import importlib.util, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
spec = importlib.util.spec_from_file_location("usd", ROOT / "research/work-items/RE-001-i3929-rust-core-p06-userstates-drop/build.py")
usd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(usd)

H = chr(35)
OLD_HIP3 = """        limits: records::Hip3Limits,
        schema: Hip3Schema,
        state: exch::Hip3State,
        HSERDE
        ss: StarState,
        HSERDE
        hip3_backstop_liquidator_state: exch::Hip3BackstopLiquidatorState,
""".replace("HSERDE", H + "[serde(default)]")
NEW_HIP3 = """        limits: records::Hip3Limits,
        schema: Box<Hip3Schema>,
        state: exch::Hip3State,
        HSERDE
        hip3_backstop_liquidator_state: exch::Hip3BackstopLiquidatorState,
        HSERDE
        ss: Option<StarState>,
        HSERDE
        df: exch::SeqMap<exch::Perp, Hip3DeployerFeeState>,
""".replace("HSERDE", H + "[serde(default)]")
FEE_TYPES = ("\nHDE Hip3GrowthMode { Enabled, Disabled, Blocked }\n"
             "HDS Hip3DeployerFee { pub fs: f64, pub gm: Hip3GrowthMode }\n"
             "HDS Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }\n")
FEE_TYPES = FEE_TYPES.replace("HDE", H + "[derive(De, Clone, Copy)] " + H + "[serde(rename_all = \"lowercase\")] pub enum")
FEE_TYPES = FEE_TYPES.replace("HDS", H + "[derive(De)] pub struct")
PINS = ["    std::hint::black_box(<std::collections::btree_set::IntoIter<exch::Perp> as Iterator>::next as *const ());\n",
        "    std::hint::black_box(<std::collections::btree_map::IntoIter<exch::Date, book::AddCrossScaledVlm> as Iterator>::next as *const ());\n"]


def prepare(work, edits=True):
    dst = usd.prepare(work, True)
    if edits:
        p = dst / "l/src/oracle_hip3.rs"
        s = p.read_text()
        if not (s.count(OLD_HIP3) == 1 and s.count(usd.RUN) == 1):
            raise AssertionError()
        s = s.replace(OLD_HIP3, NEW_HIP3) + FEE_TYPES
        p.write_text(s.replace(usd.RUN, usd.RUN + "".join(PINS)))
    return dst


def main():
    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    dst = prepare(work, "--control" not in sys.argv[2:])
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"), CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", "x86_64-unknown-linux-gnu",
                    "--features", "full"], cwd=dst, env=env, check=True)
    print(work / "target/x86_64-unknown-linux-gnu/release/deps")


if __name__ == "__main__":
    main()
