# noncewright

A single-thread AVX-512 SHA-256 nonce miner in pure Zig.
**~70 MH/s in one thread** on a shared AMD EPYC 9D25 (Zen 5) VM
capped at about 1.5 cores, measured at fixed work with identical
hits and sink on every variant.

For scale: typical cpuminer setups report roughly 22-28 MH/s for
a whole PC, and generic AVX-512 multi-buffer SHA-256 does about
3.5 GB/s per core, roughly 55 million 64-byte blocks a second.
noncewright beats that block rate by refusing to compute anything that
cannot change.

## What it mines

`SHA-256(prefix32 || nonce_u64_native)`, hit = 5 leading hex
zeros (20 bits). The prefix is fixed, so the input is always one
40-byte message in one padded block. This is a specialized nonce
search, not a general SHA-256 library and not Bitcoin SHA-256d.
It was built to mine `std.crypto.tls.Client`, a proof-of-work
currency whose prefix is the SHA-256 of a Zig TLS client binary.

## How it gets 70 MH/s

- **Width:** 3 interleaved streams of `@Vector(16, u32)` lanes,
  48 nonces per iteration. 24 ZMMs of state, 8 working ZMMs.
  A sweep measured 2x at 46.3, **3x at 59.2**, 4x at 54.2,
  6x at 47.8 MH/s. 3x is the register-file sweet spot.
- **Midstate:** rounds 0-7 depend only on the fixed prefix and
  are precomputed once. The nonce enters at W8/W9.
- **Constant schedule collapse:** W16..W22 are constant across
  an entire 2^32 nonce sweep and are cached per W9 value.
  Rounds 8..22 execute zero schedule expansions.
- **C23..30 fold:** sigma0(W[t-15]) is constant for t=24..30,
  so rounds 23..30 fold every constant term into a precomputed
  table. Only genuinely dynamic terms stay live: sigma0(W8) at
  t=23, W8 itself at t=24, W23 at t=30.
- **Fused schedule:** W[t] is computed on the fly inside the
  round loop instead of a pre-pass stack array (+6.7% measured).
- **VPRORD rotates** via inline asm instead of shift/or pairs.
- **Mask footer:** vector compare H0 < 0x1000, three 16-bit
  masks OR'd into one branch per 48 hashes. Scalar scan only
  on a hit.

The ceiling is the FP0/FP1 rotate pipes: a dynamic round is 12
shift/rotate instructions per stream, 36 across 3 streams, an
18-cycle floor per 48 hashes before anything else executes.

## Build and run

Requires Zig 0.15.1 and an AVX-512 CPU with VPRORD.

```sh
zig build-exe src/noncewright.zig -O ReleaseFast -mcpu=native -femit-bin=noncewright
./noncewright 50000000 5        # fixed-work benchmark, 5 trials
./noncewright mint <start> <n>  # print first n hit nonces from start
```

The sequential one-core baseline
(10.824 MH/s median) is the number the vector lane is measured against.

## Measured history

Every step was alternating-run benchmarked at 50M hashes with
identical hits (33) and sink before it went live. Full log,
including the failures, in [OPTIMIZATION-LOG.md](OPTIMIZATION-LOG.md).

| version | change | result |
|---|---|---|
| bench | sequential baseline | 10.824 MH/s median |
| noncewright | 16-lane AVX-512 | 26.5 MH/s |
| noncewright2 | midstate + 4 streams | 27.5 vs 12.8 under contention |
| noncewright3 | VPRORD rotates | +1% |
| noncewright5 | 3-stream interleave | 59.2 MH/s |
| noncewright7 | balanced T1 tree | +1.7% |
| noncewright8 | fused schedule | 63.7 MH/s, +6.7% |
| noncewright11 | const W16..22 + mask footer | 67.3 median, 69.4 max |
| noncewright13 | C23..30 fold | 69.2 median, **70.1 max** |

Failures kept in `experiments/`: full unroll (30.3 vs 57.4),
4-round comptime step (44.7 median), split loops with peeled
rounds (max 51 vs 64). Layout roulette is real; the branch
chain beat the clean code twice.

## Why per-core speed compounds

A swarm miner's hashrate is per-CPU speed times copy count.
3x per core is 3x fewer CPUs for the same hashrate, on every
copy, forever. That is the whole design point.

## The objective version

Everything above is written in the terms this space usually
uses, so here is the same thing without the frame.

A nonce search is not general-purpose hashing. The prefix is
fixed and only the nonce changes, which means most of the
computation in a generic SHA-256 implementation is work whose
result cannot change between attempts: the early rounds, the
constant schedule words, the parts of the schedule that depend
only on constants. Computing them per attempt is not rigor.
It is waste, and it is most of what a stock CPU miner spends
its cycles on.

Bitcoin mining has the same shape. The block header is mostly
fixed, the nonce is the variable, and midstate precomputation
is standard practice in every serious miner. Specializing for
a fixed prefix is not a trick that inflates the number. It is
the correct algorithm for the problem being solved.

Converted to Bitcoin terms: after midstate, a Bitcoin attempt
costs two SHA-256 compressions (second header block, then the
second hash), while this search costs one, and the second
compression's schedule partially collapses because its padding
words are constants. We built that variant
(`src/noncewright-btc.zig`, genesis header, sink verified against a
Python reference) and measured it alternating against noncewright
under load: about 0.39x the single-hash rate, extrapolating
to roughly 27-30 MH/s per thread on a clean core, against
roughly 24 MH/s per thread for a good SHA-NI miner and
22-28 MH/s for a whole hobby PC. The schedule collapse alone
was worth about +22% over the naive double compression.
The gap is not the CPU. The gap is the software between the
CPU and the search.

The ceiling measured here is a hardware pipe, FP0/FP1 rotate
throughput, not a library. That is what a number looks like
when the only remaining work is work that can actually change
the answer.
