//! Prints the planner's decomposition for representative batch sizes and
//! shapes, for the built-in cost model of this CPU and the Zen5
//! placeholder model (`cargo run --release --example sha256_plans`).

use xmss_mt::sha256::{CostModel, Planner, Shape};

fn main() {
    let shapes = [
        (
            "chain step (per-job CV + 1 per-job block)",
            Shape::new(true, 1, 0),
        ),
        ("PRF (shared CV + 1 per-job block)", Shape::new(false, 1, 0)),
        (
            "PRF_keygen (shared CV + per-job + shared pad)",
            Shape::new(false, 1, 1),
        ),
        ("F from IV (2 per-job blocks)", Shape::new(false, 2, 0)),
        (
            "H (shared IV + 2 per-job + shared pad)",
            Shape::new(false, 2, 1),
        ),
    ];
    let sizes = [
        1usize, 2, 3, 4, 5, 7, 8, 12, 16, 17, 32, 34, 48, 67, 100, 134, 1000,
    ];
    for (label, planner) in [
        ("built-in model for this CPU", Planner::new()),
        (
            "Zen5 PLACEHOLDER model",
            Planner::with_cost_model(CostModel::zen5_placeholder()),
        ),
    ] {
        println!("### {label}: {}\n", planner.cost_model().name);
        for (name, shape) in shapes {
            println!("{name}:");
            for n in sizes {
                let p = planner.plan(shape, n);
                let per =
                    p.cost / (n * (shape.per_job_blocks + shape.shared_blocks) as usize) as f32;
                println!("  N={n:<5} est {per:6.1} cyc/cmp  {p}");
            }
            println!();
        }
    }
}
