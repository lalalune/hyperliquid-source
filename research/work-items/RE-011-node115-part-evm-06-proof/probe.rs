use node115_child_reserve_fold::*;

fn main() {
    for status in 0..=255 {
        for gas in [0, u64::MAX - 1, u64::MAX] {
            for (refund, delta) in [(i64::MAX, 1), (i64::MIN, -1), (0, -1), (-1, 1), (1, 1)] {
                let mut parent = ParentAccounting {
                    gas_188: gas,
                    reserve: FrameWords {
                        word_190: 99,
                        word_198: 5,
                    },
                    refund_1a0: refund,
                };
                let child = ChildAccounting {
                    gas_50: 1,
                    reserve: CallResultWords {
                        word_58: 8,
                        word_60: -3,
                        raw_status_70: status,
                    },
                    refund_68: delta,
                };
                let result = settle(&mut parent, child);
                println!(
                    "{status} {gas} {refund} {delta} {result:?} {} {} {} {}",
                    parent.gas_188,
                    parent.reserve.word_190,
                    parent.reserve.word_198,
                    parent.refund_1a0
                );
            }
        }
    }
}
