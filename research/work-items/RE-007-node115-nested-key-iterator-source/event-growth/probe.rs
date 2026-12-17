#[allow(dead_code)]
mod handoff {
    include!("../event-handoff/probe.rs");
    pub use fixtures::case;
}
use node115_oracle_nested_keys::{
    dispatch::{Event, Venue},
    event_vec::GrowthError,
};

fn main() {
    limits();
    for index in 0..4 {
        let venue = if index % 2 == 1 {
            Venue::Spot
        } else {
            Venue::Perpetual { markets: 4 }
        };
        for (cap, prefix) in [(0, 0), (1, 1), (3, 3), (5, 2), (13, 1)] {
            for skip in [false, true] {
                for fail in 0..=3 {
                    print!("{index} {cap} {prefix} {} {fail}", skip as u8);
                    let mut events = Vec::with_capacity(cap);
                    for _ in 0..prefix {
                        events.push(Event {
                            tag: 90,
                            status: [90; 120],
                            reason: 90,
                            key: 90,
                            moment: [90; 12],
                            address: [90; 20],
                        });
                    }
                    let mut requests = Vec::new();
                    handoff::case(index, 10000, skip, 3, |e| {
                        venue
                            .append_event(&mut events, e, |old, layout| {
                                requests.push(format!(
                                    "{old}.{}.{}",
                                    layout.align(),
                                    layout.size()
                                ));
                                requests.len() != fail
                            })
                            .map_err(|err| match err {
                                GrowthError::Allocation(layout) => layout.size(),
                                GrowthError::Capacity => panic!(),
                            })
                    });
                    assert!(
                        events[..prefix]
                            .iter()
                            .all(|e| e.tag == 90 && e.status == [90; 120] && e.address == [90; 20])
                    );
                    print!(
                        " | {} {} {}",
                        events.capacity(),
                        events.len(),
                        requests.join(",")
                    );
                    for e in &events[prefix..] {
                        print!(
                            " {}.{}.{}.{}.{}.{}",
                            e.tag, e.status[0], e.reason, e.key, e.moment[11], e.address[0]
                        );
                    }
                    println!();
                }
            }
        }
    }
}

fn limits() {
    for (venue, stride) in [(Venue::Spot, 712), (Venue::Perpetual { markets: 4 }, 696)] {
        let max = (isize::MAX as usize) / stride;
        for old in [max / 2, max / 2 + 1, max] {
            match venue.event_growth(old) {
                Ok((_, layout)) => println!("limit {stride} {old} request {}", layout.size()),
                Err(GrowthError::Capacity) => println!("limit {stride} {old} overflow"),
                _ => panic!(),
            }
        }
    }
}
