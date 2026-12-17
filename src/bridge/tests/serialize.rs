use bridge::serialize::{serialize_state, StateField, StateWriter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Map(u32),
    Array(u32),
    Key(&'static str),
    Value(&'static str),
}

struct Recorder {
    named: bool,
    events: Vec<Event>,
    fail_at: usize,
}

impl Recorder {
    fn record(&mut self, event: Event) -> Result<(), usize> {
        let index = self.events.len();
        self.events.push(event);
        if index == self.fail_at {
            Err(index)
        } else {
            Ok(())
        }
    }
}

impl StateWriter for Recorder {
    type State = ();
    type Marker = ();
    type WriteError = usize;
    type Error = usize;

    fn named(&self) -> bool {
        self.named
    }
    fn map(&mut self, count: u32) -> Result<(), usize> {
        self.record(Event::Map(count))
    }
    fn array(&mut self, count: u32) -> Result<(), usize> {
        self.record(Event::Array(count))
    }
    fn key(&mut self, name: &'static str) -> Result<(), usize> {
        self.record(Event::Key(name))
    }
    fn value(&mut self, _: &(), field: StateField) -> Result<(), usize> {
        self.record(Event::Value(field.name()))
    }
}

#[test]
fn every_state_writer_failure_stops_at_the_observed_call() {
    // At 0x44d2370 the first five keys are inline. The ten later calls own
    // their keys, including the specialized pruned block number writer.
    let fields = [
        "eth_id_to_deposit_votes",
        "finished_deposits_data",
        "dvp",
        "dvpd",
        "dvs",
        "lfd",
        "withdrawal_signatures",
        "withdrawal_finalized_votes",
        "finished_withdrawal_to_time",
        "validator_set_signatures",
        "validator_set_finalized_votes",
        "bal",
        "last_pruned_deposit_block_number",
        "oaw",
        "r",
    ];
    for named in [false, true] {
        let mut expected = vec![if named {
            Event::Map(15)
        } else {
            Event::Array(15)
        }];
        for (index, field) in fields.into_iter().enumerate() {
            if named && index < 5 {
                expected.push(Event::Key(field));
            }
            expected.push(Event::Value(field));
        }
        for fail_at in 0..=expected.len() {
            let mut writer = Recorder {
                named,
                events: vec![],
                fail_at,
            };
            let result = serialize_state(&(), &mut writer);
            if fail_at == expected.len() {
                assert_eq!(result, Ok(()));
                assert_eq!(writer.events, expected);
            } else {
                assert_eq!(result, Err(fail_at));
                assert_eq!(writer.events, expected[..=fail_at]);
            }
        }
    }
}
