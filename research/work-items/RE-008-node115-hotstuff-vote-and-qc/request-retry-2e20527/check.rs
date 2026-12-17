use node115_consensus::voting::{
    ProposalStep,
    request::{
        state::{RequestBook, complete},
        timed_requests,
    },
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_ascii_whitespace();
        let mut clock = || {
            (
                words.next().unwrap().parse::<i32>().unwrap(),
                words.next().unwrap().parse::<u32>().unwrap(),
                words.next().unwrap().parse::<u32>().unwrap(),
            )
        };
        let previous = clock();
        let now = clock();
        let hash = [11; 32];
        let step = ProposalStep::<()>::RequestAncestor { hash, argument: 5 };
        let mut book = RequestBook::new();
        let mut actions = Vec::new();
        timed_requests(&mut book, &mut actions, previous, 91).submit_proposal(&step);
        complete(&mut book, hash, previous).unwrap();
        timed_requests(&mut book, &mut actions, now, 92).submit_proposal(&step);
        timed_requests(&mut book, &mut actions, now, 93).submit_proposal(&step);
        let last = actions.last().unwrap();
        assert_eq!(last.word, book[&hash].word);
        assert_eq!(book[&hash].pending, actions.len() == 2);
        assert_eq!(book[&hash].previous, Some(previous));
        println!("{} {}", actions.len(), last.word);
    }
}
