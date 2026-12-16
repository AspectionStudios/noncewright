const std = @import("std");

// Vector miner bench for std.crypto.tls.Client.
//
// Same input, same difficulty as mine.zig / bench.zig:
// SHA-256(SHA-256(tbzig) || nonce u64 native), hit = 5 leading
// hex zeros. The difference is width: 16 nonces at once in
// @Vector(16, u32) lanes (AVX-512 on this cell), one SHA-256
// compression per lane, hand-rolled over the single padded block
// because the input is always exactly 40 bytes.
//
// This is a fixed-work benchmark only. It mints nothing: supply
// stays whatever the wallet ledger says until Keenan rules otherwise.
// The one-core sequential baseline in BENCH.md (10.824 Mh/s) is
// still the number Keenan's nonce-space algorithm is measured
// against; this is a separate implementation lane.
//
// Build: zig build-exe noncewright.zig -O ReleaseFast -mcpu=native -femit-bin=noncewright
// Usage: ./noncewright [hashes] [trials]   defaults: 50000000, 5
// Hashes must be a multiple of 16.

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

fn splat(x: u32) V {
    return @splat(x);
}
fn sh(comptime n: u5) @Vector(16, u5) {
    return @splat(n);
}
fn rotr(x: V, comptime n: u5) V {
    return asm volatile ("vprord $" ++ std.fmt.comptimePrint("{d}", .{n}) ++ ", %[x], %[out]"
        : [out] "=x" (-> V)
        : [x] "x" (x)
    );
}
// Nonce goes in as u64 native (little-endian) bytes; the SHA-256
// block word is those bytes read big-endian, i.e. a byte swap.
fn bswap(x: V) V {
    return ((x & splat(0xff)) << sh(24)) | ((x & splat(0xff00)) << sh(8)) |
        ((x >> sh(8)) & splat(0xff00)) | (x >> sh(24));
}

pub fn main() !void {
    var gpa_state = std.heap.DebugAllocator(.{}){};
    const gpa = gpa_state.allocator();
    const args = try std.process.argsAlloc(gpa);
    defer std.process.argsFree(gpa, args);
    const mint_mode = args.len > 1 and std.mem.eql(u8, args[1], "mint");
    const mint_start: u64 = if (mint_mode and args.len > 2) try std.fmt.parseInt(u64, args[2], 10) else 0;
    const mint_target: u64 = if (mint_mode and args.len > 3) try std.fmt.parseInt(u64, args[3], 10) else 0;
    const hashes: u64 = if (mint_mode) std.math.maxInt(u64) - 16 else if (args.len > 1) try std.fmt.parseInt(u64, args[1], 10) else 50_000_000;
    const trials: usize = if (mint_mode) 1 else if (args.len > 2) try std.fmt.parseInt(usize, args[2], 10) else 5;
    if (!mint_mode and (hashes == 0 or hashes % 16 != 0 or trials == 0)) return error.BadArgs;

    const bin = try std.fs.cwd().readFileAlloc(gpa, "tbzig", 64 * 1024 * 1024);
    defer gpa.free(bin);
    var bin_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bin, &bin_hash, .{});
    std.debug.print("tbzig sha256 {x}\n", .{bin_hash});

    // Padded block template. Words 0-7: bin_hash. Word 8-9: nonce.
    // Word 10: 0x80 padding. Words 11-14: zero. Word 15: 320 bits.
    var tmpl: [16]u32 = undefined;
    for (0..8) |i| tmpl[i] = std.mem.readInt(u32, bin_hash[i * 4 ..][0..4], .big);
    tmpl[10] = 0x80000000;
    tmpl[11] = 0;
    tmpl[12] = 0;
    tmpl[13] = 0;
    tmpl[14] = 0;
    tmpl[15] = 320;

    const lane: V = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    var rates = try gpa.alloc(f64, trials);
    defer gpa.free(rates);
    var want_hits: ?u64 = null;
    var want_sink: ?u64 = null;

    // Midstate: rounds 0-7 use only constant words 0-7, identical for every nonce.
    var ms: [8]u32 = .{0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (0..8) |i| {
        const e=ms[4]; const a=ms[0];
        const s1 = std.math.rotr(u32,e,6) ^ std.math.rotr(u32,e,11) ^ std.math.rotr(u32,e,25);
        const ch = (e & ms[5]) ^ (~e & ms[6]);
        const t1 = ms[7] +% s1 +% ch +% K[i] +% tmpl[i];
        const s0 = std.math.rotr(u32,a,2) ^ std.math.rotr(u32,a,13) ^ std.math.rotr(u32,a,22);
        const maj = (a & ms[1]) ^ (a & ms[2]) ^ (ms[1] & ms[2]);
        const t2 = s0 +% maj;
        const nms: [8]u32 = .{t1 +% t2, a, ms[1], ms[2], ms[3] +% t1, e, ms[5], ms[6]};
        ms = nms;
    }
    // Constant schedule words W16..W22, cached per block keyed by W9.
    var const_w: [3][7]V = undefined;
    var const_c: [3][8]V = undefined; // C23..C30
    var const_hi: [3]?u32 = .{null} ** 3;
    for (0..trials) |trial| {
        var hits: u64 = 0;
        var sink: u64 = 0;
        const start = std.time.nanoTimestamp();
        var base: u64 = if (mint_mode) mint_start - (mint_start % 16) else 0;
        while (base < hashes) : (base += 48) {
            var w: [3][64]V = undefined;
            inline for (0..3) |blk| {
                inline for (0..8) |i| w[blk][i] = splat(tmpl[i]);
                w[blk][8] = bswap(splat(@truncate(base + blk*16)) +% lane);
                w[blk][9] = splat(@byteSwap(@as(u32, @truncate((base + blk*16) >> 32))));
                inline for (10..16) |i| w[blk][i] = splat(tmpl[i]);
            }
            inline for (0..3) |blk| {
                const hi: u32 = @truncate((base + blk*16) >> 32);
                if (const_hi[blk] == null or const_hi[blk].? != hi) {
                    const_hi[blk] = hi;
                    var sw: [23]u32 = undefined;
                    for (0..8) |i| sw[i] = tmpl[i];
                    sw[8] = 0; // nonce low: W16..22 do not depend on it
                    sw[9] = @byteSwap(hi);
                    for (10..16) |i| sw[i] = tmpl[i];
                    for (16..23) |i| {
                        const x = sw[i-15]; const y = sw[i-2];
                        const s0 = std.math.rotr(u32,x,7) ^ std.math.rotr(u32,x,18) ^ (x >> 3);
                        const s1 = std.math.rotr(u32,y,17) ^ std.math.rotr(u32,y,19) ^ (y >> 10);
                        sw[i] = sw[i-16] +% s0 +% sw[i-7] +% s1;
                    }
                    for (0..7) |j| const_w[blk][j] = splat(sw[16+j]);
                    const sg0 = struct { fn f(x: u32) u32 { return std.math.rotr(u32,x,7) ^ std.math.rotr(u32,x,18) ^ (x >> 3); } }.f;
                    const sg1 = struct { fn f(x: u32) u32 { return std.math.rotr(u32,x,17) ^ std.math.rotr(u32,x,19) ^ (x >> 10); } }.f;
                    const_c[blk][0] = splat(sw[7] +% sw[16] +% sg1(sw[21])); // +sigma0(W8)
                    const_c[blk][1] = splat(sg0(sw[9]) +% sw[17] +% sg1(sw[22])); // +W8
                    const_c[blk][2] = splat(sw[9] +% sg0(sw[10]) +% sw[18]); // +sigma1(W23)
                    const_c[blk][3] = splat(sw[10] +% sg0(sw[11]) +% sw[19]); // +sigma1(W24)
                    const_c[blk][4] = splat(sw[11] +% sg0(sw[12]) +% sw[20]); // +sigma1(W25)
                    const_c[blk][5] = splat(sw[12] +% sg0(sw[13]) +% sw[21]); // +sigma1(W26)
                    const_c[blk][6] = splat(sw[13] +% sg0(sw[14]) +% sw[22]); // +sigma1(W27)
                    const_c[blk][7] = splat(sw[14] +% sg0(sw[15])); // +W23+sigma1(W28)
                }
                inline for (0..7) |j| w[blk][16+j] = const_w[blk][j];
            }
            var a: [3]V = .{splat(ms[0])} ** 3;
            var b: [3]V = .{splat(ms[1])} ** 3;
            var c: [3]V = .{splat(ms[2])} ** 3;
            var d: [3]V = .{splat(ms[3])} ** 3;
            var e: [3]V = .{splat(ms[4])} ** 3;
            var f: [3]V = .{splat(ms[5])} ** 3;
            var g: [3]V = .{splat(ms[6])} ** 3;
            var h: [3]V = .{splat(ms[7])} ** 3;
            for (8..23) |i| {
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
            {
                const i: usize = 23;
                inline for (0..3) |blk| {
                    const x = w[blk][8];
                    w[blk][23] = const_c[blk][0] +% (rotr(x, 7) ^ rotr(x, 18) ^ (x >> sh(3)));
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
            {
                const i: usize = 24;
                inline for (0..3) |blk| w[blk][24] = const_c[blk][1] +% w[blk][8];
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
            for (25..30) |i| {
                inline for (0..3) |blk| {
                    const y = w[blk][i - 2];
                    w[blk][i] = const_c[blk][i - 23] +% (rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10)));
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
            for (30..64) |i| {
                inline for (0..3) |blk| {
                    const x = w[blk][i - 15];
                    const y = w[blk][i - 2];
                    const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> sh(3));
                    const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> sh(10));
                    w[blk][i] = w[blk][i - 16] +% s0 +% w[blk][i - 7] +% s1;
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
            // Hit = first 5 hex digits zero = H0 < 0x1000.
            // Sink matches bench.zig: sum of digest[31] = low byte of H7.
            var masks: [3]u16 = undefined;
            inline for (0..3) |blk| {
                const h0v = a[blk] +% splat(0x6a09e667);
                masks[blk] = @bitCast(h0v < splat(0x1000));
                sink +%= @reduce(.Add, (h[blk] +% splat(0x5be0cd19)) & splat(0xff));
            }
            if ((masks[0] | masks[1] | masks[2]) != 0) {
                inline for (0..3) |blk| {
                    if (masks[blk] != 0) {
                        const h0: [16]u32 = a[blk] +% splat(0x6a09e667);
                        for (0..16) |i| {
                            if (h0[i] < 0x1000 and base + blk*16 + i >= mint_start) {
                                hits += 1;
                                if (mint_mode) std.debug.print("HIT {d}\n", .{base + blk*16 + i});
                            }
                        }
                    }
                }
            }
            if (mint_mode and hits >= mint_target) break;
        }
        const elapsed_ns: u64 = @intCast(std.time.nanoTimestamp() - start);
        const rate = @as(f64, @floatFromInt(hashes)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1e9) / 1e6;
        rates[trial] = rate;
        std.debug.print("trial {d}: {d:.3} Mh/s  {d} hashes  {d:.3} s  hits {d}  sink {d}\n", .{
            trial + 1, rate, hashes, @as(f64, @floatFromInt(elapsed_ns)) / 1e9, hits, sink,
        });
        if (want_hits) |wh| {
            if (wh != hits or want_sink.? != sink) return error.TrialsDisagree;
        } else {
            want_hits = hits;
            want_sink = sink;
        }
    }
    std.mem.sort(f64, rates, {}, std.sort.asc(f64));
    const median = if (trials % 2 == 1) rates[trials / 2] else (rates[trials / 2 - 1] + rates[trials / 2]) / 2.0;
    std.debug.print("noncewright median {d:.3} Mh/s  min {d:.3}  max {d:.3}  hits {d} per {d} hashes\n", .{
        median, rates[0], rates[trials - 1], want_hits.?, hashes,
    });
}
