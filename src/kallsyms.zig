//! Compact target-kernel symbol lookup used by the generic LKM loader.

const std = @import("std");

const blob = @embedFile("kallsyms.bin");
const header_len = 20;

comptime {
    if (blob.len < header_len) @compileError("kallsyms.bin truncated");
    if (!std.mem.eql(u8, blob[0..4], "O3KL")) @compileError("kallsyms.bin bad magic");
}

pub const count: usize = std.mem.readInt(u32, blob[8..12], .little);
pub const kernel_base: u64 = std.mem.readInt(u64, blob[12..20], .little);

const hashes_off = header_len;
const offsets_off = header_len + count * 8;

fn hashName(name: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (name) |c| {
        h ^= c;
        h *%= 0x100000001b3;
    }
    return h;
}

/// Link-time address of a kernel symbol (before adding the KASLR slide).
pub fn lookup(name: []const u8) ?u64 {
    const h = hashName(name);
    var lo: usize = 0;
    var hi: usize = count;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const at = hashes_off + mid * 8;
        const got = std.mem.readInt(u64, blob[at..][0..8], .little);
        if (got < h) {
            lo = mid + 1;
        } else if (got > h) {
            hi = mid;
        } else {
            const off = std.mem.readInt(u32, blob[offsets_off + mid * 4 ..][0..4], .little);
            return kernel_base + off;
        }
    }
    return null;
}

test "kallsyms table has 139832 symbols and known addresses" {
    try std.testing.expectEqual(@as(usize, 139832), count);
    try std.testing.expectEqual(@as(u64, 0xffffffc080000000), lookup("_text").?);
    try std.testing.expectEqual(@as(u64, 0xffffffc08023a290), lookup("sock_rfree").?);
    try std.testing.expectEqual(@as(u64, 0xffffffc082969630), lookup("selinux_state").?);
    try std.testing.expect(lookup("definitely_not_a_kernel_symbol") == null);
}
