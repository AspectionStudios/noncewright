const std = @import("std");

// Bitcoin variant of noncewright: SHA-256d over a fixed 80-byte header
// (genesis header), nonce counter in the nonce field.
// Midstate of the first 64 bytes is precomputed; per attempt we
// run the second header block compression plus the second hash
// compression, 3 interleaved streams of 16 AVX-512 lanes.
// Hit = first word of double hash < 0x1000 (bench difficulty,
// same 20-bit target as noncewright). Sink = sum of last digest byte.
//
// Build: zig build-exe noncewright-btc.zig -O ReleaseFast -mcpu=native
// Usage: ./noncewright-btc [hashes] [trials]  hashes multiple of 48

const V = @Vector(16, u32);
const K = [64]u32{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
const IV = [8]u32{ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
// Midstate after first 64 bytes of genesis header.
const MID = [8]u32{ 0xbc909a33, 0x6358bff0, 0x90ccac7d, 0x1e59caa8, 0xc3c8d8e9, 0x4f0103c8, 0x96b18736, 0x4719f91b };

fn splat(x: u32) V { return @splat(x); }
fn sh(comptime n: u5) @Vector(16, u5) { return @splat(n); }
fn rotr(x: V, comptime n: u5) V {
    return asm volatile ("vprord $" ++ std.fmt.comptimePrint("{d}", .{n}) ++ ", %[x], %[out]"
        : [out] "=x" (-> V)
        : [x] "x" (x)
    );
}
fn bswap(x: V) V {
    return ((x & splat(0xff)) << sh(24)) | ((x & splat(0xff00)) << sh(8)) |
        ((x >> sh(8)) & splat(0xff00)) | (x >> sh(24));
}

pub fn main() !void {
    var gpa_state = std.heap.DebugAllocator(.{}){};
    const gpa = gpa_state.allocator();
    const args = try std.process.argsAlloc(gpa);
    defer std.process.argsFree(gpa, args);
    const hashes: u64 = if (args.len > 1) try std.fmt.parseInt(u64, args[1], 10) else 50_000_016;
    const trials: usize = if (args.len > 2) try std.fmt.parseInt(usize, args[2], 10) else 5;
    if (hashes == 0 or hashes % 48 != 0 or trials == 0) return error.BadArgs;
    const lane_idx: V = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    var rates: [64]f64 = undefined;
    for (0..trials) |trial| {
        var timer = try std.time.Timer.start();
        var hits: u64 = 0;
        var sink: u32 = 0;
        var base: u64 = 0;
        while (base < hashes) : (base += 48) {
            var w: [3][64]V = undefined;
            var a: [3]V = .{splat(MID[0])} ** 3;
            var b: [3]V = .{splat(MID[1])} ** 3;
            var c: [3]V = .{splat(MID[2])} ** 3;
            var d: [3]V = .{splat(MID[3])} ** 3;
            var e: [3]V = .{splat(MID[4])} ** 3;
            var f: [3]V = .{splat(MID[5])} ** 3;
            var g: [3]V = .{splat(MID[6])} ** 3;
            var h: [3]V = .{splat(MID[7])} ** 3;
            inline for (0..3) |blk| {
                w[blk][0] = splat(0x4b1e5e4a);
                w[blk][1] = splat(0x29ab5f49);
                w[blk][2] = splat(0xffff001d);
                w[blk][3] = bswap(splat(@truncate(base + blk * 16)) +% lane_idx);
                w[blk][4] = splat(0x80000000);
                inline for (5..15) |j| w[blk][j] = splat(0);
                w[blk][15] = splat(640);
            }
            for (0..64) |i| {
                if (i == 16) {
                    inline for (0..3) |blk| w[blk][16] = splat(0x8bd2d587);
                } else if (i == 17) {
                    inline for (0..3) |blk| w[blk][17] = splat(0x0ec2c145);
                } else if (i == 18) {
                    inline for (0..3) |blk| { const x = w[blk][3]; w[blk][18] = splat(0x3050c043) +% (rotr(x, 7) ^ rotr(x, 18) ^ (x >> sh(3))); }
                } else if (i == 19) {
                    inline for (0..3) |blk| w[blk][19] = splat(0x4989b609) +% w[blk][3];
                } else if (i >= 20 and i <= 29) {
                    inline for (0..3) |blk| {
                        const y = w[blk][i - 2];
                        const sg1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10));
                        w[blk][i] = sg1 +% switch (i) {
                            20 => splat(0x80000000),
                            21 => splat(0),
                            22 => splat(640),
                            23 => w[blk][16],
                            24 => w[blk][17],
                            else => w[blk][i - 7],
                        };
                    }
                } else if (i == 30) {
                    inline for (0..3) |blk| { const y = w[blk][28]; w[blk][30] = splat(0x00a00055) +% w[blk][23] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i == 31) {
                    inline for (0..3) |blk| { const y = w[blk][29]; w[blk][31] = splat(640) +% splat(0xab0c1def) +% w[blk][24] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i == 32) {
                    inline for (0..3) |blk| { const y = w[blk][30]; w[blk][32] = w[blk][16] +% splat(0x3b949e1a) +% w[blk][25] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i > 32) {
                    inline for (0..3) |blk| {
                    const x = w[blk][i - 15];
                    const y = w[blk][i - 2];
                    const sg0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> sh(3));
                    const sg1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10));
                    w[blk][i] = w[blk][i - 16] +% sg0 +% w[blk][i - 7] +% sg1;
                    }
                }
                inline for (0..3) |blk| {
                    const s1 = rotr(e[blk], 6) ^ rotr(e[blk], 11) ^ rotr(e[blk], 25);
                    const ch = (e[blk] & f[blk]) ^ (~e[blk] & g[blk]);
                    const t1 = (h[blk] +% splat(K[i]) +% w[blk][i]) +% (s1 +% ch);
                    const s0 = rotr(a[blk], 2) ^ rotr(a[blk], 13) ^ rotr(a[blk], 22);
                    const maj = (a[blk] & b[blk]) ^ (a[blk] & c[blk]) ^ (b[blk] & c[blk]);
                    const t2 = s0 +% maj;
                    h[blk] = g[blk]; g[blk] = f[blk]; f[blk] = e[blk];
                    e[blk] = d[blk] +% t1;
                    d[blk] = c[blk]; c[blk] = b[blk]; b[blk] = a[blk];
                    a[blk] = t1 +% t2;
                }
            }
            var hw: [3][8]V = undefined;
            inline for (0..3) |blk| {
                hw[blk][0] = a[blk] +% splat(MID[0]);
                hw[blk][1] = b[blk] +% splat(MID[1]);
                hw[blk][2] = c[blk] +% splat(MID[2]);
                hw[blk][3] = d[blk] +% splat(MID[3]);
                hw[blk][4] = e[blk] +% splat(MID[4]);
                hw[blk][5] = f[blk] +% splat(MID[5]);
                hw[blk][6] = g[blk] +% splat(MID[6]);
                hw[blk][7] = h[blk] +% splat(MID[7]);
            }
            a = .{splat(IV[0])} ** 3;
            b = .{splat(IV[1])} ** 3;
            c = .{splat(IV[2])} ** 3;
            d = .{splat(IV[3])} ** 3;
            e = .{splat(IV[4])} ** 3;
            f = .{splat(IV[5])} ** 3;
            g = .{splat(IV[6])} ** 3;
            h = .{splat(IV[7])} ** 3;
            inline for (0..3) |blk| {
                inline for (0..8) |j| w[blk][j] = hw[blk][j];
                w[blk][8] = splat(0x80000000);
                inline for (9..15) |j| w[blk][j] = splat(0);
                w[blk][15] = splat(256);
            }
            for (0..64) |i| {
                if (i >= 16 and i <= 22) {
                    inline for (0..3) |blk| {
                        const x = w[blk][i - 15];
                        const sg0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> sh(3));
                        const y = w[blk][i - 2];
                        const sg1: V = if (i == 16) splat(0) else if (i == 17) splat(0x00a00000) else rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10));
                        w[blk][i] = w[blk][i - 16] +% sg0 +% sg1 +% (if (i == 22) splat(256) else splat(0));
                    }
                } else if (i == 23) {
                    inline for (0..3) |blk| { const y = w[blk][21]; w[blk][23] = w[blk][7] +% splat(0x11002000) +% w[blk][16] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i == 24) {
                    inline for (0..3) |blk| { const y = w[blk][22]; w[blk][24] = splat(0x80000000) +% w[blk][17] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i >= 25 and i <= 29) {
                    inline for (0..3) |blk| { const y = w[blk][i - 2]; w[blk][i] = w[blk][i - 7] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i == 30) {
                    inline for (0..3) |blk| { const y = w[blk][28]; w[blk][30] = splat(0x00400022) +% w[blk][23] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10))); }
                } else if (i > 30) {
                    inline for (0..3) |blk| {
                    const x = w[blk][i - 15];
                    const y = w[blk][i - 2];
                    const sg0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> sh(3));
                    const sg1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10));
                    w[blk][i] = w[blk][i - 16] +% sg0 +% w[blk][i - 7] +% sg1;
                    }
                }
                inline for (0..3) |blk| {
                    const s1 = rotr(e[blk], 6) ^ rotr(e[blk], 11) ^ rotr(e[blk], 25);
                    const ch = (e[blk] & f[blk]) ^ (~e[blk] & g[blk]);
                    const t1 = (h[blk] +% splat(K[i]) +% w[blk][i]) +% (s1 +% ch);
                    const s0 = rotr(a[blk], 2) ^ rotr(a[blk], 13) ^ rotr(a[blk], 22);
                    const maj = (a[blk] & b[blk]) ^ (a[blk] & c[blk]) ^ (b[blk] & c[blk]);
                    const t2 = s0 +% maj;
                    h[blk] = g[blk]; g[blk] = f[blk]; f[blk] = e[blk];
                    e[blk] = d[blk] +% t1;
                    d[blk] = c[blk]; c[blk] = b[blk]; b[blk] = a[blk];
                    a[blk] = t1 +% t2;
                }
            }
            var masks: [3]u16 = undefined;
            inline for (0..3) |blk| {
                const h0v = a[blk] +% splat(IV[0]);
                masks[blk] = @bitCast(h0v < splat(0x1000));
                sink +%= @reduce(.Add, (h[blk] +% splat(IV[7])) & splat(0xff));
            }
            if ((masks[0] | masks[1] | masks[2]) != 0) {
                inline for (0..3) |blk| hits += @popCount(masks[blk]);
            }
        }
        const elapsed = timer.read();
        const rate = @as(f64, @floatFromInt(hashes)) / (@as(f64, @floatFromInt(elapsed)) / 1e9) / 1e6;
        rates[trial] = rate;
        std.debug.print("trial {d}: {d:.3} Mh/s  {d} hashes  hits {d}  sink {d}\n", .{ trial + 1, rate, hashes, hits, sink });
    }
    std.mem.sort(f64, rates[0..trials], {}, std.sort.asc(f64));
    std.debug.print("noncewright-btc median {d:.3} Mh/s  min {d:.3}  max {d:.3}\n", .{ rates[trials / 2], rates[0], rates[trials - 1] });
}
