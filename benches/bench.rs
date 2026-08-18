//! benchmarks for falconed.

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use falconed::SigningKey;
use falconed::os_rng;

fn bench_keygen(c: &mut Criterion) {
    c.bench_function("SigningKey::generate", |b| {
        b.iter(|| {
            let sk = SigningKey::generate(&mut os_rng());
            black_box(sk)
        })
    });
}

fn bench_sign(c: &mut Criterion) {
    let sk = SigningKey::generate(&mut os_rng());
    let msg = b"the quick brown fox jumps over the lazy dog";

    c.bench_function("SigningKey::sign", |b| {
        b.iter(|| {
            let sig = sk.sign(black_box(msg)).unwrap();
            black_box(sig)
        })
    });
}

fn bench_verify(c: &mut Criterion) {
    let sk = SigningKey::generate(&mut os_rng());
    let pk = sk.verifying_key().unwrap();
    let msg = b"the quick brown fox jumps over the lazy dog";
    let sig = sk.sign(msg).unwrap();

    c.bench_function("VerifyingKey::verify", |b| {
        b.iter(|| {
            let result = pk.verify(black_box(msg), black_box(&sig));
            black_box(result)
        })
    });
}

fn bench_verify_fast(c: &mut Criterion) {
    let sk = SigningKey::generate(&mut os_rng());
    let pk = sk.verifying_key().unwrap();
    let msg = b"the quick brown fox jumps over the lazy dog";
    let sig = sk.sign(msg).unwrap();

    c.bench_function("VerifyingKey::verify_fast", |b| {
        b.iter(|| {
            let result = pk.verify_fast(black_box(msg), black_box(&sig));
            black_box(result)
        })
    });
}

fn bench_verifying_key_derivation(c: &mut Criterion) {
    let sk = SigningKey::generate(&mut os_rng());

    c.bench_function("SigningKey::verifying_key", |b| {
        b.iter(|| {
            let pk = sk.verifying_key().unwrap();
            black_box(pk)
        })
    });
}

criterion_group!(
    benches,
    bench_keygen,
    bench_sign,
    bench_verify,
    bench_verify_fast,
    bench_verifying_key_derivation,
);

criterion_main!(benches);
