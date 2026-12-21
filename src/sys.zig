//! Minimal Linux aarch64 syscall layer (no libc).
//!
//! Fallible wrappers return `SysError!T`; optional values are `?T` at the
//! call sites.  Size / optional outputs are returned, not passed via pointers.

const std = @import("std");
const errno = @import("errno.zig");
const linux = std.os.linux;

pub const SysError = errno.SysError;

pub const AT_FDCWD: i32 = -100;
pub const O = linux.O;
pub const O_RDONLY: O = .{ .ACCMODE = .RDONLY };

pub fn open(path: [*:0]const u8, flags: O, mode: u32) SysError!i32 {
    const r = linux.syscall4(.openat, @as(u32, @bitCast(AT_FDCWD)), @intFromPtr(path), @as(u32, @bitCast(flags)), mode);
    return @intCast(try errno.check(r));
}

pub fn read(fd: i32, buf: []u8) SysError!usize {
    while (true) {
        const r = linux.syscall3(.read, @as(u32, @bitCast(fd)), @intFromPtr(buf.ptr), buf.len);
        _ = errno.check(r) catch |err| {
            if (err == error.Interrupted) continue;
            return err;
        };
        return r;
    }
}

pub fn write(fd: i32, buf: []const u8) SysError!usize {
    while (true) {
        const r = linux.syscall3(.write, @as(u32, @bitCast(fd)), @intFromPtr(buf.ptr), buf.len);
        _ = errno.check(r) catch |err| {
            if (err == error.Interrupted) continue;
            return err;
        };
        return r;
    }
}

pub fn writeAll(fd: i32, buf: []const u8) SysError!void {
    var off: usize = 0;
    while (off < buf.len) {
        const n = try write(fd, buf[off..]);
        if (n == 0) return error.InputOutput;
        off += n;
    }
}

pub fn close(fd: i32) void {
    _ = linux.syscall1(.close, @as(u32, @bitCast(fd)));
}

pub fn exit(code: u32) noreturn {
    _ = linux.syscall1(.exit_group, code);
    unreachable;
}

pub fn usleep(us: u64) void {
    var ts: linux.timespec = .{ .sec = @intCast(us / 1_000_000), .nsec = @intCast((us % 1_000_000) * 1000) };
    while (true) {
        const r = linux.syscall2(.nanosleep, @intFromPtr(&ts), 0);
        _ = errno.check(r) catch |err| {
            if (err == error.Interrupted) continue;
            return;
        };
        return;
    }
}

pub fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.syscall2(.clock_gettime, 1, @intFromPtr(&ts)); // CLOCK_MONOTONIC
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

pub fn fork() SysError!i32 {
    // aarch64 has no fork(2): clone(SIGCHLD, NULL, NULL, NULL, 0)
    const r = linux.syscall5(.clone, 17, 0, 0, 0, 0);
    return @intCast(try errno.check(r));
}

/// `wait4(pid, status, options, NULL)`; retries EINTR so parents don't
/// mistake a transient interruption for the child's exit status.
pub fn wait4(pid: i32, status: *i32, options: u32) SysError!i32 {
    while (true) {
        const r = linux.syscall4(.wait4, @as(u32, @bitCast(pid)), @intFromPtr(status), options, 0);
        _ = errno.check(r) catch |err| {
            if (err == error.Interrupted) continue;
            return err;
        };
        return @intCast(r);
    }
}

pub fn pipe2(flags: u32) SysError![2]i32 {
    var fds: [2]i32 = undefined;
    _ = try errno.check(linux.syscall2(.pipe2, @intFromPtr(&fds), flags));
    return fds;
}

pub fn memfdCreate(name: [*:0]const u8, flags: u32) SysError!i32 {
    return @intCast(try errno.check(linux.syscall2(.memfd_create, @intFromPtr(name), flags)));
}

pub fn finitModule(fd: i32, params: [*:0]const u8, flags: u32) SysError!void {
    _ = try errno.check(linux.syscall3(.finit_module, @as(u32, @bitCast(fd)), @intFromPtr(params), flags));
}

/// newfstatat, returning the file size.
pub fn fileSize(path: [*:0]const u8) SysError!u64 {
    var st: [256]u8 = undefined;
    const r = linux.syscall4(.newfstatat, @as(u32, @bitCast(AT_FDCWD)), @intFromPtr(path), @intFromPtr(&st), 0);
    _ = try errno.check(r);
    // arm64 (asm-generic/stat.h): st_dev 0, st_ino 8, st_mode 16, st_nlink 20,
    // st_uid 24, st_gid 28, st_rdev 32, __pad1 40, st_size 48.
    return std.mem.readInt(u64, st[48..56], .little);
}

/// Read a whole small file into `buf`; returns the filled slice.  The byte
/// after the slice is always NUL (best-effort C-string compatibility).
pub fn readFile(path: [*:0]const u8, buf: []u8) SysError![]u8 {
    if (buf.len == 0) return error.InvalidArgument;
    const fd = try open(path, O_RDONLY, 0);
    defer close(fd);
    var n: usize = 0;
    while (n + 1 < buf.len) {
        const r = try read(fd, buf[n .. buf.len - 1]);
        if (r == 0) break;
        n += r;
    }
    buf[n] = 0;
    return buf[0..n];
}

/// Write a string to `path` (create + truncate).
pub fn writeFile(path: [*:0]const u8, s: []const u8) SysError!void {
    const fd = try open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    defer close(fd);
    try writeAll(fd, s);
}

/// fsync a path (used to persist the redirect-created log's directory entry
/// so the file survives an f2fs crash-recovery rollback after a panic).
pub fn fsyncPath(path: [*:0]const u8) void {
    const fd = open(path, O_RDONLY, 0) catch return;
    defer close(fd);
    _ = linux.syscall1(.fsync, @as(u32, @bitCast(fd)));
}

pub fn mmapAnon(size: usize) SysError![*]u8 {
    // PROT_READ|PROT_WRITE, MAP_PRIVATE(0x02)|MAP_ANONYMOUS(0x20)
    const r = linux.syscall6(.mmap, 0, size, 3, 0x22, @as(u32, @bitCast(@as(i32, -1))), 0);
    return @ptrFromInt(try errno.check(r));
}

pub fn munmap(ptr: [*]u8, size: usize) void {
    _ = linux.syscall2(.munmap, @intFromPtr(ptr), size);
}

pub const Utsname = extern struct {
    sysname: [65]u8,
    nodename: [65]u8,
    release: [65]u8,
    version: [65]u8,
    machine: [65]u8,
    domainname: [65]u8,
};

pub fn uname() Utsname {
    var u: Utsname = undefined;
    _ = linux.syscall1(.uname, @intFromPtr(&u));
    return u;
}

/// Release string from uname(2) as a slice (NUL trimmed).
pub fn releaseStr(u: *const Utsname) []const u8 {
    const raw = &u.release;
    const end = std.mem.indexOfScalar(u8, raw, 0) orelse raw.len;
    return raw[0..end];
}
