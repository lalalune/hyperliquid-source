"""build.py WORK [--control]: build the state harness for the drop_in_place::<OutcomeTracker> census.

Starts from the prepare() of RE-001-node115-p06-clearinghouse-drop (RE-008 state harness with the #115 field orders,
MainOrHip3 layout and iterator pins of that packet and of RE-001-i3929-rust-core-p06-userstates-drop) and adds:
  CONSUMERS: two never-inlined by-value consumers, one of BTreeMap<TemplateId, Template> (the ntt map of the template
             tracker) and one of IndexMap<Question, QuestionSpec> (qts). The first keeps btree_map::IntoIter::drop a
             shared out-of-line function, so BTreeMap::drop is inlined into the record drop as in #115.
  PIN: the address of btree_set::IntoIter<Outcome>::next is taken, so the drop of QuestionSpec.o is inlined around a
       shared dying_next. drop_in_place::<Bucket<Question, QuestionSpec>> then grows to 213 bytes, stays out of line
       and the Vec drop of qts is inlined into the record drop, as in #115.
--control skips these edits (the clearinghouse-drop build).
"""
import importlib.util, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
spec = importlib.util.spec_from_file_location("chd", ROOT / "research/work-items/RE-001-node115-p06-clearinghouse-drop/build.py")
chd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chd)

H = chr(35)
CONSUMERS = (H + "[inline(never)]\nfn each_template(m: std::collections::BTreeMap<TemplateId, Template>, f: fn(TemplateId, Template)) "
             "{ for (k, v) in m { f(k, v); } }\n"
             + H + "[inline(never)]\nfn each_question(m: indexmap::IndexMap<exch::Question, exch::QuestionSpec>, "
             "f: fn(exch::Question, exch::QuestionSpec)) { for (k, v) in m { f(k, v); } }\n")
CALLS = ("    std::hint::black_box(<std::collections::btree_set::IntoIter<exch::Outcome> as Iterator>::next as *const ());\n"
         "    each_template(std::hint::black_box(Default::default()), std::hint::black_box(|_, _| ()));\n"
         "    each_question(std::hint::black_box(Default::default()), std::hint::black_box(|_, _| ()));\n")


def prepare(work, edits=True):
    dst = chd.prepare(work, True)
    if edits:
        p = dst / "l/src/oracle_hip3.rs"
        s = p.read_text()
        if not (s.count(chd.usd.RUN) == 1):
            raise AssertionError()
        p.write_text(s.replace(chd.usd.RUN, CONSUMERS + chd.usd.RUN + CALLS))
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
