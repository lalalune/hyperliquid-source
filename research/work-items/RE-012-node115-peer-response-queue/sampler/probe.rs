
// Compiled in the same module to inspect the private cursor without
// exposing buffer state in the library API. Inputs are synthetic.
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut data = line.split_whitespace().map(|x| x.parse::<usize>().unwrap());
        let lo = data.next().unwrap();
        let hi = data.next().unwrap();
        let start = data.next().unwrap();
        let mut stream = [0; 128];
        for (pair, sample) in stream[start..].chunks_exact_mut(2).zip(data) {
            pair[0] = sample as u32;
            pair[1] = (sample >> 32) as u32;
        }
        let mut refills = 0;
        let mut s = Sampler::new(stream[..64].try_into().unwrap(), start, |words| {
            refills += 1;
            assert_eq!(refills, 1);
            words.copy_from_slice(&stream[64..]);
        });
        let result = s.sample(lo..=hi);
        let cursor = s.cursor;
        println!("{result} {cursor} {refills}");
    }
}
