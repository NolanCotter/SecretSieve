use criterion::{Criterion, criterion_group, criterion_main};
use secretsieve_core::{CompiledRule, Confidence, MarkerStyle, redact_stream};

fn streaming(c: &mut Criterion) {
    let input = ("line=ordinary diagnostic output\n")
        .repeat(50_000)
        .into_bytes();
    let rules = vec![
        CompiledRule::literal("BENCH", Confidence::High, b"not-a-real-benchmark-value").unwrap(),
    ];
    c.bench_function("streaming-1.5mb-no-match", |b| {
        b.iter(|| {
            let mut out = Vec::new();
            redact_stream(
                &mut input.as_slice(),
                &mut out,
                "bench",
                &rules,
                MarkerStyle::Tagged,
            )
            .unwrap();
        })
    });
}
criterion_group!(benches, streaming);
criterion_main!(benches);
