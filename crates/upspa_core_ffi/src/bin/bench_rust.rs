use std::time::Instant;
use upspa_core_ffi::{
    encode_password_deterministically, DeterministicPasswordParams, PasswordPolicyInput,
};

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p / 100.0) * (sorted.len() as f64 - 1.0);
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    let weight = rank - lower as f64;
    sorted[lower] * (1.0 - weight) + sorted[upper] * weight
}

fn main() {
    let base_params = DeterministicPasswordParams {
        vinfo: "bench-secret-seed-value-12345".to_string(),
        origin: "https://login.example.com".to_string(),
        uid: "benchmark_user@example.com".to_string(),
        suid: "suid-bench-42".to_string(),
        counter: 0,
        policy: PasswordPolicyInput {
            min_length: Some(20),
            max_length: Some(32),
            require_lowercase: Some(true),
            require_uppercase: Some(true),
            require_digit: Some(true),
            require_special: Some(true),
            allowed_specials: Some("!@#$%^&*".to_string()),
            ..Default::default()
        },
    };

    let cold_start = Instant::now();
    let _ = encode_password_deterministically(base_params.clone()).expect("Cold start failed");
    let init_ms = cold_start.elapsed().as_secs_f64() * 1000.0;

    for i in 0..100 {
        let mut p = base_params.clone();
        p.counter = i;
        let _ = encode_password_deterministically(p);
    }

    const ITERATIONS: usize = 10_000;
    let mut latencies_us = Vec::with_capacity(ITERATIONS);

    for i in 0..ITERATIONS {
        let mut p = base_params.clone();
        p.counter = (i % 1000) as u32;

        let start = Instant::now();
        let _ = encode_password_deterministically(p).expect("Benchmark execution failed");
        let elapsed_us = start.elapsed().as_secs_f64() * 1_000_000.0;
        latencies_us.push(elapsed_us);
    }

    latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let sum: f64 = latencies_us.iter().sum();
    let mean_us = sum / latencies_us.len() as f64;
    let median_us = percentile(&latencies_us, 50.0);
    let p95_us = percentile(&latencies_us, 95.0);
    let p99_us = percentile(&latencies_us, 99.0);
    let min_us = latencies_us.first().copied().unwrap_or(0.0);
    let max_us = latencies_us.last().copied().unwrap_or(0.0);

    println!("=== Rust Native Benchmark (10,000 Iterations) ===");
    println!("Init (cold start): {:.3} ms", init_ms);
    println!("Min:    {:.2} µs", min_us);
    println!("Mean:   {:.2} µs", mean_us);
    println!("Median: {:.2} µs", median_us);
    println!("P95:    {:.2} µs", p95_us);
    println!("P99:    {:.2} µs", p99_us);
    println!("Max:    {:.2} µs", max_us);

    println!(
        "\nJSON_RESULT: {{\"platform\": \"Rust Native\", \"init_ms\": {:.3}, \"min_us\": {:.2}, \"mean_us\": {:.2}, \"median_us\": {:.2}, \"p95_us\": {:.2}, \"p99_us\": {:.2}, \"max_us\": {:.2}}}",
        init_ms, min_us, mean_us, median_us, p95_us, p99_us, max_us
    );
}
