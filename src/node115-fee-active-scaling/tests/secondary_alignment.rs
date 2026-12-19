use node115_fee_active_scaling::{CreditLedger, CreditWord, SecondaryEntry};

struct TestLedger([u64; 2]);
impl CreditLedger for TestLedger {
    type Stop = &'static str;
    fn lookup(
        &mut self,
        which: CreditWord,
        _user: &[u8; 20],
        _key: u64,
    ) -> Result<&mut u64, Self::Stop> {
        Ok(&mut self.0[usize::from(which == CreditWord::Secondary)])
    }
}

#[test]
fn misaligned_secondary_entry_terminates_without_infinite_loop() {
    for (cursor, end) in [(0u64, 1u64), (32u64, 31u64)] {
        let entry = SecondaryEntry {
            cursor,
            end,
            remaining: 100,
            destination: [0xaa; 20],
        };
        let mut ledger = TestLedger([0, 0]);
        let mut reads = 0usize;
        let result = entry.distribute(
            1,
            &mut ledger,
            |_| {
                reads += 1;
                if reads > 4 {
                    return Err("infinite loop");
                }
                Ok([0u8; 28])
            },
            |_, _| Ok(()),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(reads, 0);
        assert_eq!(ledger.0, [100, 100]);
    }
}
