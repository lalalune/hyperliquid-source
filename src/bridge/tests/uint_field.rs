use bridge::tracker_field::{UintField, UintWriter};

struct Sink {
    mode: u8,
    fail_key: bool,
    fail_value: bool,
    name: Option<&'static str>,
    number: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct Failure(u8);

impl From<u8> for Failure {
    fn from(word: u8) -> Self {
        Self(word)
    }
}

impl UintWriter for Sink {
    type Marker = u8;
    type WriteError = u8;
    type FieldError = Failure;

    fn mode(&self) -> u8 {
        self.mode
    }

    fn write_key(&mut self, name: &'static str) -> Result<(), u8> {
        assert!(self.number.is_none());
        assert!(self.name.replace(name).is_none());
        if self.fail_key {
            Err(0)
        } else {
            Ok(())
        }
    }

    fn write_uint(&mut self, n: u64) -> Result<u8, u8> {
        assert!(self.number.replace(n).is_none());
        if self.fail_value {
            Err(1)
        } else {
            Ok(0xcf)
        }
    }
}

#[test]
fn scalar_fields_short_circuit_only_on_key_failure() {
    for (field, name) in [
        (UintField::Balance, "bal"),
        (
            UintField::LastPrunedDepositBlockNumber,
            "last_pruned_deposit_block_number",
        ),
    ] {
        for mode in [0, 1, 2, 255] {
            for (fail_key, fail_value) in
                [(true, true), (true, false), (false, true), (false, false)]
            {
                for n in [0, 127, 128, u64::MAX] {
                    let mut sink = Sink {
                        mode,
                        fail_key,
                        fail_value,
                        name: None,
                        number: None,
                    };
                    let result = field.write(&mut sink, n);
                    assert_eq!(sink.name, (mode != 0).then_some(name));
                    if mode != 0 && fail_key {
                        assert_eq!(sink.number, None);
                        assert_eq!(result, Err(Failure(0)));
                    } else {
                        assert_eq!(sink.number, Some(n));
                        assert_eq!(result, if fail_value { Err(Failure(1)) } else { Ok(()) });
                    }
                }
            }
        }
    }
}
