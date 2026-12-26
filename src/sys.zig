//! Minimal Linux aarch64 syscall layer (no libc).
//!
//! Built on `std.os.linux` / `std.posix` wrappers; a raw syscall is kept only
//! for operations the standard library does not wrap (finit_module, stat).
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

fn check(r: usize) SysError!usize {
    const e = linux.errno(r);
    if (e == .SUCCESS) return r;
    return errno.fromErrno(@intFromEnum(e));
}

pub fn open(path: [*:0]const u8, flags: O, mode: u32) SysError!i32 {
    return @intCast(try check(linux.openat(AT_FDCWD, path, flags, mode)));
}

pub fn read(fd: i32, buf: []u8) SysError!usize {
    while (true) {
        const r = linux.read(fd, buf.ptr, buf.len);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => return errno.fromErrno(@intFromEnum(e)),
        }
    }
}

pub fn write(fd: i32, buf: []const u8) SysError!usize {
    while (true) {
        const r = linux.write(fd, buf.ptr, buf.len);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return r,
            .INTR => continue,
            else => return errno.fromErrno(@intFromEnum(e)),
        }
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
    _ = linux.close(fd);
}

pub fn exit(code: u32) noreturn {
    linux.exit_group(@intCast(code));
}

pub fn usleep(us: u64) void {
    var ts = linux.timespec{
        .sec = @intCast(us / 1_000_000),
        .nsec = @intCast((us % 1_000_000) * 1000),
    };
    while (true) {
        const r = linux.nanosleep(&ts, null);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return,
            .INTR => continue,
            else => return,
        }
    }
}

pub fn nowMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

pub fn fork() SysError!i32 {
    // aarch64 has no fork(2); std wraps it as clone(SIGCHLD, NULL, 0, 0, 0).
    return @intCast(try check(linux.fork()));
}

/// `wait4(pid, status, options, NULL)`; retries EINTR so parents don't
/// mistake a transient interruption for the child's exit status.
pub fn wait4(pid: i32, status: *i32, options: u32) SysError!i32 {
    while (true) {
        const r = linux.wait4(pid, status, options, null);
        const e = linux.errno(r);
        switch (e) {
            .SUCCESS => return @intCast(r),
            .INTR => continue,
            else => return errno.fromErrno(@intFromEnum(e)),
        }
    }
}

pub fn pipe2(flags: u32) SysError![2]i32 {
    var fds: [2]i32 = undefined;
    _ = try check(linux.pipe2(&fds, @bitCast(flags)));
    return fds;
}

pub fn memfdCreate(name: [*:0]const u8, flags: u32) SysError!i32 {
    return @intCast(try check(linux.memfd_create(name, flags)));
}

pub fn finitModule(fd: i32, params: [*:0]const u8, flags: u32) SysError!void {
    // std.os.linux has no finit_module wrapper; raw syscall is required.
    _ = try errno.check(linux.syscall3(.finit_module, @as(u32, @bitCast(fd)), @intFromPtr(params), flags));
}

/// newfstatat, returning the file size.  std has no stat wrapper on this
/// target, so this is one of the few direct syscalls.
pub fn fileSize(path: [*:0]const u8) SysError!u64 {
    var st: [256]u8 align(8) = undefined;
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
    _ = linux.fsync(fd);
}

pub fn mmapAnon(size: usize) SysError![*]u8 {
    const r = try check(linux.mmap(
        null,
        size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ));
    return @ptrFromInt(r);
}

pub fn munmap(ptr: [*]u8, size: usize) void {
    const aligned: [*]align(std.heap.page_size_min) u8 = @alignCast(ptr);
    std.posix.munmap(aligned[0..size]);
}

pub const Utsname = std.posix.utsname;

pub fn uname() Utsname {
    return std.posix.uname();
}

/// Release string from uname(2) as a slice (NUL trimmed).
pub fn releaseStr(u: *const Utsname) []const u8 {
    const raw = &u.release;
    const end = std.mem.indexOfScalar(u8, raw, 0) orelse raw.len;
    return raw[0..end];
}
