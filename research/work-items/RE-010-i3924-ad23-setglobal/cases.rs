// Synthetic helper contracts used only by rustc --test. These prices,
// names, failure codes and accounts describe no user or network data.
use super::*;
use std::cell::RefCell;
use std::mem::{align_of, offset_of, size_of};

#[derive(Default)]
struct Calls {
    steps: Vec<&'static str>,
    fail: Option<&'static str>,
    updates: Vec<(bool, Option<String>)>,
    indexed_prices: Vec<(usize, u32)>,
    entries: Vec<Entry>,
}
thread_local! {
    static TRACE: RefCell<Calls> = RefCell::default();
}

fn step(name: &'static str) -> R<()> {
    TRACE.with_borrow_mut(|trace| {
        trace.steps.push(name);
        if trace.fail == Some(name) {
            Err(Error::Owned(name.to_owned()))
        } else {
            Ok(())
        }
    })
}

pub(super) unsafe fn lookup_raw(out: &mut MaybeUninit<R<usize>>, name: &str, dex: &Dex) {
    assert_eq!(dex[0], 42);
    step("lookup").unwrap();
    out.write(match name {
        "alias" | "named" => Ok(7),
        k if k.starts_with('p') => Ok(k[1..].parse::<usize>().unwrap()),
        _ => Err(Error::Owned(name.to_owned())),
    });
}

pub(super) fn parse(price: &str) -> R<Decimal> {
    step("parse")?;
    match price.parse::<i32>() {
        Ok(v) => Ok([v as u32, 0, 0, 0]),
        Err(_) => Err(Error::Owned("unparseable".into())),
    }
}

pub(super) fn cmp_ext(a: &Decimal, b: &Decimal) -> i8 {
    step("compare").unwrap();
    assert_eq!(b, &[0; 4]);
    (a[0] as i32).signum() as i8
}

pub(super) fn row_ext(dex: &Dex, i: &usize, prices: &Prices, item: &Row) -> R<Entry> {
    assert_eq!(dex[0], 42);
    step("row")?;
    if *i == 0 {
        TRACE.with_borrow_mut(|trace| {
            trace.indexed_prices = prices.iter().map(|(k, v)| (*k, v[0])).collect()
        });
    }
    match item[0].as_deref() {
        None => Ok(None),
        Some("fail") => Err(Error::Owned("row".into())),
        Some(_) => Ok(Some([*i as u32; 14])),
    }
}

pub(super) fn active(validator: &Validators, user: &User) -> bool {
    assert_eq!(validator[0], 33);
    assert_eq!(*user, [9; 20]);
    step("active").is_ok()
}

pub(super) fn prepare(rows: Vec<Entry>, index: u32, dex: &Dex) -> R<Request> {
    assert_eq!(dex[0], 42);
    assert_eq!(index, 0);
    step("prepare")?;
    TRACE.with_borrow_mut(|trace| trace.entries = rows);
    Ok([17; 13])
}

pub(super) fn apply_ext(s: &mut State, req: Request, index: u32) -> R<Vec<String>> {
    assert_eq!(s.dexes[0][0], 42);
    assert_eq!(req, [17; 13]);
    assert_eq!(index, 0);
    step("apply")?;
    Ok(vec!["applied".to_owned()])
}

pub(super) fn update_ext(_: &mut State, native: bool, price: Option<&String>) -> R<()> {
    TRACE.with_borrow_mut(|trace| trace.updates.push((native, price.cloned())));
    step(if native { "native" } else { "rate" })
}

fn state() -> State {
    let mut s = State {
        pre: [0; if cfg!(recording) { 0x1330 } else { 0x7c0 }],
        dexes: vec![[42; 162], [43; 162]],
        middle: [0; 0x3f08 - 0x7d8],
        validators: [0; 12],
    };
    s.validators[0] = 33;
    s
}

fn action(items: &[(&str, &str)]) -> Action {
    Action {
        rows: vec![[None, None]],
        external: Map::Small(
            items
                .iter()
                .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        ),
        rate: None,
        native: None,
    }
}

fn run(a: &Action, fail: Option<&'static str>) -> (Reply, Calls) {
    TRACE.set(Calls {
        fail,
        ..Default::default()
    });
    let reply = set_global(a, [9; 20], &mut state());
    (reply, TRACE.take())
}

#[test]
fn layouts_and_result_tags() {
    assert_eq!((size_of::<Error>(), align_of::<Error>()), (112, 16));
    assert_eq!((size_of::<Reply>(), align_of::<Reply>()), (128, 16));
    assert_eq!(
        (size_of::<Row>(), size_of::<Entry>(), size_of::<Request>()),
        (48, 60, 104)
    );
    assert_eq!(
        (size_of::<Action>(), size_of::<Prices>(), size_of::<Iter>()),
        (104, 32, 72)
    );
    assert_eq!(
        (
            offset_of!(Action, external),
            offset_of!(Action, rate),
            offset_of!(Action, native)
        ),
        (24, 56, 80)
    );
    let shift = if cfg!(recording) { 0xb70 } else { 0 };
    assert_eq!(offset_of!(State, dexes), 0x7c0 + shift);
    assert_eq!(offset_of!(State, validators), 0x3f08 + shift);
    // All inspected words are initialized discriminants in this pinned build.
    let success: R<Decimal> = Ok([1; 4]);
    let failure: Reply = Err(Error::Inactive);
    unsafe {
        assert_eq!(std::ptr::from_ref(&success).cast::<u16>().read(), 0x1a2);
        let tag = std::ptr::from_ref(&failure).cast::<u8>();
        assert_eq!(tag.read(), 0xf);
        assert_eq!(tag.add(16).cast::<u16>().read(), 0x98);
    }
}

#[test]
fn unknown_keys_skip_price_and_duplicates_replace() {
    let too_long = "z".repeat(101);
    let mut a = action(&[("alias", "19"), ("bad", &too_long), ("named", "3")]);
    a.rows.extend([[Some("row".into()), None], [None, None]]);
    a.native = Some("8".into());
    a.rate = Some("9".into());
    let (reply, c) = run(&a, None);
    assert!(matches!(reply, Ok(Success::Prices(ref v)) if v == &["applied"]));
    assert_eq!(c.indexed_prices, [(7, 3)]);
    assert_eq!(c.entries, [None, Some([1; 14]), None]);
    assert_eq!(
        c.steps,
        [
            "lookup", "parse", "compare", "lookup", "lookup", "parse", "compare", "row", "row",
            "row", "active", "prepare", "apply", "native", "rate"
        ]
    );
    assert_eq!(
        c.updates,
        [(true, Some("8".into())), (false, Some("9".into()))]
    );
}

#[test]
fn wrapped_ring_and_tree_produce_the_same_prices() {
    let mut a = action(&[]);
    let mut ring = VecDeque::with_capacity(5);
    for _ in 0..4 {
        ring.push_back(("unused".to_owned(), "0".to_owned()));
    }
    for _ in 0..3 {
        ring.pop_front();
    }
    ring.extend((1..5).map(|i| (format!("p{i}"), i.to_string())));
    ring.pop_front();
    assert!(!ring.as_slices().1.is_empty());
    let tree = ring.iter().cloned().collect();
    a.external = Map::Small(ring);
    let (ok1, r) = run(&a, None);
    a.external = Map::Large(tree);
    let (ok2, t) = run(&a, None);
    assert!(ok1.is_ok() && ok2.is_ok());
    assert_eq!(r.indexed_prices, [(1, 1), (2, 2), (3, 3), (4, 4)]);
    assert_eq!(r.indexed_prices, t.indexed_prices);
    assert_eq!(t.updates, [(true, None), (false, None)]);
}

#[test]
fn bounds_count_bytes_and_check_key_before_lookup() {
    let exact = "é".repeat(50);
    let over = format!("{exact}a");
    let (reply, c) = run(&action(&[(&exact, "ignored")]), None);
    assert!(reply.is_ok());
    assert_eq!(c.steps[0], "lookup");
    let (reply, c) = run(&action(&[(&over, "ignored")]), None);
    assert!(matches!(reply, Err(Error::TooLong(_))));
    assert!(c.steps.is_empty());
    let at_limit = format!("{:0>100}", "2");
    assert!(run(&action(&[("named", &at_limit)]), None).0.is_ok());
    let (reply, c) = run(&action(&[("named", &over)]), None);
    assert!(matches!(reply, Err(Error::TooLong(_))));
    assert_eq!(c.steps, ["lookup"]);
}

#[test]
fn check_both_ten_thousand_limits_in_order() {
    let mut a = action(&[]);
    a.external = Map::Large(
        (0..10_000)
            .map(|n| (format!("p{n}"), "2".to_owned()))
            .collect(),
    );
    let (reply, c) = run(&a, None);
    assert!(reply.is_ok());
    assert_eq!(c.indexed_prices.len(), 10_000);
    if let Map::Large(m) = &mut a.external {
        m.insert("extra".into(), "bad".into());
    }
    let (reply, c) = run(&a, None);
    assert!(matches!(reply, Err(Error::TooLong(_))));
    assert!(c.steps.is_empty());
    let mut b = action(&[("named", "2")]);
    b.rows = vec![[None, None]; 10_000];
    let (reply, c) = run(&b, None);
    assert!(reply.is_ok());
    assert_eq!(c.entries.len(), 10_000);
    b.rows.push([None, None]);
    let (reply, c) = run(&b, None);
    assert!(matches!(reply, Err(Error::TooLong(_))));
    assert_eq!(c.steps, ["lookup", "parse", "compare"]);
}

#[test]
fn decimal_and_row_failures_short_circuit() {
    for px in ["0", "-1"] {
        let (reply, c) = run(&action(&[("named", px)]), None);
        assert!(matches!(reply, Err(Error::NonPositive)));
        assert_eq!(c.steps, ["lookup", "parse", "compare"]);
    }
    let (reply, c) = run(&action(&[("named", "bad")]), None);
    assert!(matches!(reply, Err(Error::Owned(ref x)) if x == "unparseable"));
    assert_eq!(c.steps, ["lookup", "parse"]);
    let mut a = action(&[]);
    a.rows.extend([[Some("fail".into()), None], [None, None]]);
    let (reply, c) = run(&a, None);
    assert!(matches!(reply, Err(Error::Owned(ref x)) if x == "row"));
    assert_eq!(c.steps, ["row", "row"]);
}

#[test]
fn validator_and_helper_errors_stop_later_calls() {
    let a = action(&[("named", "1")]);
    let expected = [
        "lookup", "parse", "compare", "row", "active", "prepare", "apply", "native", "rate",
    ];
    for end in [1, 3, 4, 5, 6, 7, 8] {
        let fail = expected[end];
        let (result, c) = run(&a, Some(fail));
        assert_eq!(c.steps, expected[..=end]);
        if fail == "active" {
            assert!(matches!(result, Err(Error::Inactive)));
        } else {
            assert!(matches!(result, Err(Error::Owned(ref x)) if x == fail));
        }
    }
}

#[test]
#[should_panic(expected = "Missing")]
fn missing_dex_panics_before_validation() {
    let mut s = state();
    s.dexes.clear();
    let _ = set_global(&action(&[(&"k".repeat(101), "0")]), [9; 20], &mut s);
}
