// SPDX-License-Identifier: MIT
// Produce sparse synthetic nodes and expected normal disposal events.
struct Tree {
    fan: u64,
    nodes: u64,
    entries: u64,
    phase: usize,
}
impl Tree {
    fn visit(&mut self, height: u64, parent: u64, edge: u64) -> u64 {
        self.nodes += 1;
        let node = 0x1000000 + self.nodes * 1024;
        println!("m {} {parent}", node + 352);
        println!("m {} {edge}", node + 448);
        println!("m {} {}", node + 450, self.fan - 1);
        for j in 0..self.fan {
            if height > 0 {
                let child = self.visit(height - 1, node, j);
                println!("m {} {child}", node + 456 + j * 8);
            }
            if j + 1 == self.fan {
                break;
            }
            let ptr = 0x4000000 + self.entries * 4096;
            let n = [0, 1 << 63, 3, u64::MAX, 1][(self.phase + self.entries as usize) % 5];
            self.entries += 1;
            println!("yield {node} {height} {j}");
            println!("m {} {n}", node + 32 * j);
            if !matches!(n, 0 | 0x8000000000000000) {
                println!("m {} {ptr}", node + 32 * j + 8);
                println!("free {ptr} {}", n.wrapping_mul(24));
            }
        }
        println!("free {node} {}", if height == 0 { 456 } else { 552 });
        node
    }
}
fn main() {
    for (fan, h) in [
        (0, 0),
        (1, 0),
        (2, 0),
        (12, 0),
        (2, 1),
        (7, 1),
        (3, 2),
        (2, 8),
        (2, 9),
    ] {
        for phase in 0..if fan > 1 { 5 } else { 1 } {
            let mut tree = Tree {
                fan,
                nodes: 0,
                entries: 0,
                phase,
            };
            let root = if fan == 0 { 0 } else { tree.visit(h, 0, 0) };
            println!("end {root} {h} {} {fan} {phase}", tree.entries);
        }
    }
}
