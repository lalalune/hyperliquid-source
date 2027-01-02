"""Model the surviving order map separately from its two serialized forms."""
from pathlib import Path
import subprocess
import sys
root = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-report-json/stage.py", root], check=True)
lib = root / "l/src/lib.rs"
lib.write_text(lib.read_text(encoding="utf-8").replace("State)>() == 136", "State)>() == 112"), encoding="utf-8")
book = root / "l/src/book.rs"
s = book.read_text(encoding="utf-8")
s = s.replace("reduce_only_oids: BTreeSet<Oid>", "reduce_only_oids: VecDeque<Oid>")
s = s.replace("pub U: L1Map<Oid, UntriggeredOrder<M>>", "pub U: Option<L1Map<Oid, UntriggeredOrder<M>>>")
s = s.replace("r: BTreeSet<Oid>", "r: VecDeque<Oid>").replace(", v: L1Map<Oid, TriggerOrder<M>>", "")
old = "BookUserState { b: s.book_order_keys, r: s.reduce_only_oids, u: s.U, v: s.untriggered_orders }"
assert s.count(old) == 1
book.write_text(s.replace(old, """
    let u = s.U.unwrap_or_else(|| {
        let lift = |(id, trigger)| (id, UntriggeredOrder::Trigger(trigger));
        let rows = match s.untriggered_orders.store {
            Store::Small(q) => q.into_iter().map(lift).collect(),
            Store::Large(m) => m.into_iter().map(lift).collect(),
        };
        L1Map::from_sorted_rows(rows)
    });
    BookUserState { b: s.book_order_keys, r: s.reduce_only_oids, u }
"""), encoding="utf-8")
s = book.read_text(encoding="utf-8")
needle = "fn from(s: UserStateSerde<M>)"
assert s.count(needle) == 1
book.write_text(s.replace(needle, "#[inline(never)] " + needle), encoding="utf-8")
# Keep the book and tuple contexts, omitting the stand-alone state reader.
s = book.read_text(encoding="utf-8")
needle = "both::<BookUserState<SpotMarket>>(b); "
assert s.count(needle) == 1
book.write_text(s.replace(needle, ""), encoding="utf-8")
s = lib.read_text(encoding="utf-8")
needle = "    walk::<User, State>(std::hint::black_box(Default::default()));"
assert s.count(needle) == 1
lib.write_text(s.replace("type State = book::BookUserState<book::PerpMarket>;",
                         "type State = book::BookUserState<book::SpotMarket>;")
                .replace(needle, "    use_it::<(User, State)>(b);"), encoding="utf-8")
