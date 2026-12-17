use std::hint::black_box;
use tokio_metrics::TaskMonitor;

fn interval(monitor: &TaskMonitor) {
    black_box(monitor.intervals().next());
}

fn main() {
    black_box(interval as fn(_));
    black_box(TaskMonitor::cumulative as fn(_) -> _);
}
