use node115_base::lock_id::{
    CodeLocation, LockOrderWitness,
    name::LockIdRef,
    order::{Conflict, Edges, Site, conflicts, observe},
};
use std::{cell::RefCell, hash::RandomState};

type Table = RefCell<Edges<RandomState>>;

fn location(line: u32) -> CodeLocation {
    CodeLocation {
        fln: "fixture.rs",
        line,
    }
}

fn site(token: u64, line: u32) -> Site {
    Site {
        id: LockIdRef {
            token,
            location: location(7),
        },
        call_location: location(line),
    }
}

fn witness(a: &Site, b: &Site) -> LockOrderWitness {
    LockOrderWitness {
        a_lock_code_location: a.call_location,
        b_lock_code_location: b.call_location,
    }
}

fn record(table: &Table, a: &Site, b: &Site) -> Option<Conflict> {
    observe(a, b, || table.borrow(), || table.borrow_mut())
}

#[test]
fn first_witness_survives_repeats_and_reverse_reports_both_sites() {
    let edges = Table::default();
    let (a, b) = (site(1, 11), site(2, 22));
    assert!(record(&edges, &a, &b).is_none());
    let (mut later_a, later_b) = (site(1, 33), site(2, 44));
    later_a.id.location.fln = String::from("fixture.rs").leak();
    // A second immutable borrow is possible. A write would panic.
    let guard = edges.borrow();
    assert!(record(&edges, &later_a, &later_b).is_none());
    drop(guard);
    let conflict = record(&edges, &later_b, &later_a).unwrap();
    assert!(conflict.reverse_edge == (a.id, b.id));
    assert_eq!(conflict.reverse_witness, witness(&a, &b));
    assert!(conflict.lock_a == later_b && conflict.lock_b == later_a);
    assert_eq!(edges.borrow().len(), 1);
}

#[test]
fn write_side_rechecks_both_directions_after_releasing_reader() {
    let (a, b) = (site(1, 11), site(2, 22));
    let earlier = witness(&site(1, 33), &site(2, 44));
    for (forward, reverse) in [(true, false), (false, true), (true, true)] {
        let table = Table::default();
        let result = observe(
            &a,
            &b,
            || table.borrow(),
            || {
                let mut writer = table.borrow_mut();
                if forward {
                    writer.insert((a.id, b.id), earlier);
                }
                if reverse {
                    writer.insert((b.id, a.id), earlier);
                }
                writer
            },
        );
        assert_eq!(result.is_some(), reverse);
        if let Some(found) = result {
            assert!(found.reverse_edge == (b.id, a.id));
            assert_eq!(found.reverse_witness, earlier);
        }
        let map = table.borrow();
        assert_eq!(map.get(&(a.id, b.id)), forward.then_some(&earlier));
        assert_eq!(map.get(&(b.id, a.id)), reverse.then_some(&earlier));
    }
}

#[test]
fn self_edge_and_equal_tokens_with_distinct_identity_locations() {
    let edges = Table::default();
    let a = site(u64::MAX, 3);
    let mut b = a.clone();
    b.id.location.line += 1;
    assert!(record(&edges, &a, &a).is_none());
    assert!(record(&edges, &a, &a).is_none());
    assert!(record(&edges, &a, &b).is_none());
    assert!(record(&edges, &b, &a).is_some());
    assert!(record(&edges, &b, &b).is_none());
    a.id.remove_incident_edges(&mut edges.borrow_mut());
    assert_eq!(edges.borrow().len(), 1);
    assert!(edges.borrow().contains_key(&(b.id, b.id)));
    assert!(record(&edges, &b, &a).is_none());
}

#[test]
fn collection_skips_misses_and_keeps_slice_order_across_growth() {
    let edges = Table::default();
    let new = site(0, 50);
    let held: Vec<_> = (1..=12).map(|i| site(i, i as u32)).collect();
    let run = |slice: &[Site]| {
        conflicts(slice, &new.id, &new.call_location, |a, b| {
            record(&edges, a, b)
        })
    };
    assert!(run(&[]).is_empty());
    for old in held.iter().skip(1).step_by(2) {
        assert!(record(&edges, &new, old).is_none());
    }
    assert!(run(&held[..1]).is_empty());
    let results = run(&held);
    assert_eq!(results.len(), 6);
    for (old, found) in held.iter().skip(1).step_by(2).zip(results) {
        assert!(found.lock_a == *old && found.lock_b == new);
        assert_eq!(found.reverse_witness, witness(&new, old));
    }
    assert_eq!(edges.borrow().len(), held.len());
}
