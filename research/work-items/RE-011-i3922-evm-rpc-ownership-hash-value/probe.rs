// MIT. Independent model of the bounded array collector's helper-result protocol.
// This models decoded helper outcomes, NOT JSON parsing or the enclosing reader.
#[derive(Clone, Copy, Debug)]
enum Step { Byte(u8), End, LookaheadError, ValueError }
#[derive(Debug, PartialEq)]
enum Error { Propagated, Length(usize) }
fn collect(steps: &[Step]) -> Result<[u8; 32], Error> {
    let mut bytes = [0; 32];
    for (index, out) in bytes.iter_mut().enumerate() {
        match steps[index] {
            Step::Byte(value) => *out = value,
            Step::End => return Err(Error::Length(index)),
            Step::LookaheadError | Step::ValueError => return Err(Error::Propagated),
        }
    }
    match steps[32] {
        Step::Byte(_) => Err(Error::Length(33)),
        Step::End | Step::LookaheadError | Step::ValueError => Ok(bytes),
    }
}
fn main() {
    let expected = std::array::from_fn(|i| (i * 7) as u8);
    let mut steps: Vec<_> = expected.iter().copied().map(Step::Byte).collect();
    steps.push(Step::End);
    assert_eq!(collect(&steps), Ok(expected));
    let mut checks = 1;
    for i in 0..32 {
        for (step, error) in [(Step::End, Error::Length(i)),
                              (Step::LookaheadError, Error::Propagated),
                              (Step::ValueError, Error::Propagated)] {
            let mut input = steps.clone(); input[i] = step;
            assert_eq!(collect(&input), Err(error)); checks += 1;
        }
    }
    for value in 0..=255 {
        steps[32] = Step::Byte(value);
        assert_eq!(collect(&steps), Err(Error::Length(33))); checks += 1;
    }
    for tail in [Step::End, Step::LookaheadError, Step::ValueError] {
        steps[32] = tail;
        assert_eq!(collect(&steps), Ok(expected)); checks += 1;
    }
    println!("PASS: {checks} scripted helper-result cases; no target or JSON execution");
}
