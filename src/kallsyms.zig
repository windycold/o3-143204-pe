//! Compact target-kernel symbol lookup used by the generic LKM loader.
//!
//! Embeds every exported kernel symbol (`__ksymtab_*`) plus the 469-symbol
//! 9romax target table (exp61821s gc3cd730ba182), all imports of the current
//! 9romax LKM (`android17-6.18-kg5_kernelsu.ko`), the 7spro reference
//! KernelSU variant imports and test symbols (`tools/ksu_syms.txt`):
//! ~9,526 entries / ~114 KB instead of the full 139,832-symbol map (~1.7 MB).
//! Regenerate with `tools/gen_kallsyms.py` (or `--no-exports` for a ~6 KB
//! allow-list build, `--ko <module.ko>` for another LKM, `--all` for the
//! complete kernel kallsyms map).

const std = @import("std");
const addrs = @import("kernel_addrs.zig");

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

test "curated kallsyms table stays small and resolves known target addresses" {
    // Guard against accidentally re-embedding the full 139,832-symbol map.
    try std.testing.expect(count >= 250 and count <= 20000);
    try std.testing.expectEqual(addrs.KERNEL_BASE, lookup("_text").?);
    try std.testing.expectEqual(addrs.SOCK_RFREE, lookup("sock_rfree").?);
    try std.testing.expectEqual(addrs.SELINUX_STATE, lookup("selinux_state").?);
    try std.testing.expect(lookup("prepare_creds") != null);
    try std.testing.expect(lookup("__arm64_sys_close") != null);
    // Regression: all supported KernelSU variants must resolve; these three
    // are imported by the reference kernelsu-violin.ko build.
    try std.testing.expect(lookup("anon_inode_getfd") != null);
    try std.testing.expect(lookup("fsnotify_destroy_group") != null);
    try std.testing.expect(lookup("mutex_trylock") != null);
    // 9romax gc3cd730ba182 469-symbol target table entries (some non-exported).
    try std.testing.expect(lookup("_printk") != null);
    try std.testing.expect(lookup("__alloc_skb") != null);
    try std.testing.expect(lookup("__arch_copy_from_user") != null);
    try std.testing.expect(lookup("access_process_vm") != null);
    try std.testing.expect(lookup("backing_file_mmap") != null);
    try std.testing.expect(lookup("__tracepoint_sys_enter") != null);
    // Every strong import of the currently used 9romax LKM must resolve, so
    // the loader reports `KSU_INPROC_FINIT ok bound=247 missing=0`.
    for (@import("ksu_ko_imports.zig").names) |name| {
        try std.testing.expect(lookup(name) != null);
    }
    try std.testing.expect(lookup("definitely_not_a_kernel_symbol") == null);
}
