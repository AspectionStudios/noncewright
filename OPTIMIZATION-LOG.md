# Optimization log

Method: alternating 50M-hash runs, variants interleaved so VM
load hits all of them. A variant only counts if hits (33) and
sink are identical to the live miner. Median and max both
reported; on a shared 1.5-core VM the max is the cleaner
ceiling estimate and the median carries co-tenant load.
Hypervisor steal measured 0-1%; jitter is load inside the VM.

Host: AMD EPYC 9D25, AVX-512F/BW, SHA-NI present, Zig 0.15.1.

## Wins, in order

- **Sequential baseline:** 10.824 MH/s median, one core.
- **16-lane vector:** 26.5 MH/s, 2.45x baseline.
- **Midstate precompute (rounds 0-7):** the nonce occupies
  W8+W9, so rounds 0-7 are prefix-only. Correcting an early
  claim of skipping 0-8 mattered; W8 is nonce.
- **VPRORD:** +1%. LLVM was not emitting rotate instructions
  from shift/or pairs.
- **Interleave sweep:** 2 streams 46.3, **3 streams 59.2**,
  4 streams 54.2, 6 streams 47.8 MH/s. 24 state ZMMs + 8
  working ZMMs is the sweet spot; past it, W history spills.
- **Balanced T1 tree:** +1.7% in the rolled loop.
- **Fused schedule:** W[t] on the fly instead of a pre-pass
  stack array, 63.7 vs 59.7 MH/s (+6.7%). While W was a stack
  array, L1d load/store ports were the wall and ALU savings
  did not move the needle.
- **Const W16..22 + mask footer:** 67.3 median / 69.4 max vs
  60.6 / 64.4. The scalar hit-check footer had been costing
  more than anyone estimated.
- **C23..30 fold:** sigma0(W[t-15]) is constant for t=24..30.
  Folding every constant term of rounds 23..30 into a table,
  keeping dynamic terms live (sigma0(W8) at 23, W8 at 24,
  W23 at 30): 69.2 median / 70.1 max. An over-folded version
  of the table that also folded W8 and W23 would be wrong.

## Losses, kept as evidence

- **Full schedule collapse to W38:** no gain, 56.1 vs 56.1.
  Tested before the fused schedule, when L1d was the wall.
- **Full unroll + balanced tree:** catastrophic, 30.3 vs
  57.4 MH/s. Register allocator blowup.
- **4-round comptime step:** 44.7 median. Same family.
- **KW early-add** (add K[t] to W[t] before T1): wash alone,
  dragged the fold version down when combined. LLVM already
  reassociates the add off the carry chain.
- **Table alignment + loop .p2align + branch hints:** worse,
  65.1 median. Front-end was not the bottleneck; shifting
  Op Cache windows cost more than the hints gained.
- **Split loops, peeled 23/24, C-loop 25..29:** lost twice,
  max 51 vs 64 and 42 vs 51. Duplicating the round body
  across five loops bloats code; the per-round branch chain
  it removed was cheaper.
- **-mcpu=znver5:** wash vs native within noise.
- **nice priority:** permission denied in the VM, even as
  root. Capabilities are dropped.

## Ceiling analysis

A dynamic round (t=30..63) executes 12 shift/rotate
instructions per stream: Sigma0 and Sigma1 are 3 rotates
each, sigma0 and sigma1 are 2 rotates plus a shift each.
Across 3 streams that is 36 instructions retiring only on
FP0/FP1, 2 per cycle, an 18-cycle floor per 48 hashes
before adds, ternlog, loop control, or co-tenant load.
~70 MH/s peak is that wall. Past it: more cores, or an
algorithm that does not evaluate every nonce.
