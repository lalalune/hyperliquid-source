use super::{bytes, Exchange};
use exchange::end_block::{EndBlockCheck, EndBlockInput, EndBlockRoute, QueuedAction, SystemSend};
use exchange::token_scaling::U256;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn limbs(s: &str) -> [u64; 4] {
    let b = bytes::<32>(s);
    std::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()))
}

fn sequence(n: Option<u64>) -> String {
    n.map_or("-".to_owned(), |x| x.to_string())
}

pub fn run(mut input: std::str::SplitWhitespace<'_>) {
    let mut next = || input.next().unwrap();
    fn word(s: &str) -> u64 {
        s.parse().unwrap()
    }
    let tag = word(next());
    let mut ex = Exchange::new();
    let state = &mut ex.end_state;
    state.latched = word(next()) != 0;
    state.wrap_sends = word(next()) != 0;
    state.special_token = (word(next()) != 0).then_some(word(next()));
    state.sequence = (word(next()) != 0).then_some(word(next()));
    state.dispatch_count = word(next());
    state.high_water = limbs(next());
    let candidate = limbs(next());
    let sends = (0..word(next()))
        .map(|_| SystemSend {
            context: bytes(next()),
            token: word(next()),
            amount: word(next()),
            recipient: bytes(next()),
        })
        .collect();
    let queued = (0..word(next()))
        .map(|_| QueuedAction {
            tag: word(next()),
            payload: bytes(next()),
            sender: bytes(next()),
            context: bytes(next()),
        })
        .collect();
    let increments = (0..word(next()))
        .map(|_| (bytes(next()), word(next())))
        .collect();
    assert!(input.next().is_none());
    let mut total = None;
    let mut calls = vec![];
    let out = ex.end_block_actions(
        EndBlockInput {
            sends,
            queued,
            increments,
        },
        |_, sum| {
            total = Some(sum);
            match tag {
                1 => EndBlockCheck::Compare(U256(candidate)),
                2 => EndBlockCheck::Unchanged,
                0 | 3 => EndBlockCheck::Latch,
                _ => panic!(),
            }
        },
        |ex, request| {
            let context = match request.route {
                EndBlockRoute::Direct(arm) => {
                    assert_eq!(arm.index, 57);
                    "-".to_string()
                }
                EndBlockRoute::Wrapped { context } => hex(context),
            };
            let data = if request.tag == 0xbf {
                &request.payload[..36]
            } else {
                request.payload
            };
            let state = &ex.end_state;
            calls.push(format!(
                "{} {} {} {} {} {} {}",
                hex(&request.sender),
                request.tag,
                hex(data),
                context,
                state.dispatch_count,
                state.dispatch_active as u8,
                sequence(state.sequence)
            ));
            calls.len()
        },
    );
    let state = &ex.end_state;
    let high: Vec<_> = state
        .high_water
        .iter()
        .flat_map(|n| n.to_le_bytes())
        .collect();
    print!(
        "{} {} {} {} {} {} {} {}",
        total.unwrap(),
        out.sum_overflows,
        out.first_latch as u8,
        state.latched as u8,
        hex(&high),
        state.dispatch_count,
        state.dispatch_active as u8,
        sequence(state.sequence)
    );
    for map in [&state.held, &state.accumulated] {
        print!(" {}", map.len());
        for (key, value) in map {
            print!(" {} {value}", hex(key));
        }
    }
    assert_eq!(calls.len(), out.receipts.len());
    for (i, receipt) in out.receipts.into_iter().enumerate() {
        assert_eq!(receipt.reply, i + 1);
        assert!(calls[i].starts_with(&format!("{} {} ", hex(&receipt.sender), receipt.tag)));
        print!(" {}", calls[i]);
    }
    println!();
}
