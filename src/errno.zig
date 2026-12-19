//! Linux errno <-> Zig error mapping for the raw syscall layers.
//!
//! Syscall wrappers return `SysError!T`; callers use `try` / `catch` and
//! compare error values instead of negative-errno sentinels.

pub const SysError = error{
    PermissionDenied, // 1 EPERM
    FileNotFound, // 2 ENOENT
    Interrupted, // 4 EINTR
    InputOutput, // 5 EIO
    NotExecutable, // 8 ENOEXEC
    BadFileDescriptor, // 9 EBADF
    WouldBlock, // 11 EAGAIN / EWOULDBLOCK
    OutOfMemory, // 12 ENOMEM
    AccessDenied, // 13 EACCES
    Fault, // 14 EFAULT
    Busy, // 16 EBUSY
    AlreadyExists, // 17 EEXIST
    NoDevice, // 19 ENODEV
    NotDirectory, // 20 ENOTDIR
    IsDirectory, // 21 EISDIR
    InvalidArgument, // 22 EINVAL
    TooManySystemOpenFiles, // 23 ENFILE
    TooManyOpenFiles, // 24 EMFILE
    NoSpaceLeft, // 28 ENOSPC
    BrokenPipe, // 32 EPIPE
    NameTooLong, // 36 ENAMETOOLONG
    NotSupported, // 38 ENOSYS
    NotEmpty, // 39 ENOTEMPTY
    NoData, // 61 ENODATA
    ProtocolError, // 71 EPROTO
    OperationNotSupported, // 95 EOPNOTSUPP
    AddressFamilyNotSupported, // 97 EAFNOSUPPORT
    AddressInUse,
    AddressNotAvailable,
    NetworkUnreachable,
    ConnectionAborted,
    ConnectionReset,
    AlreadyConnected, // 106 EISCONN
    NotConnected, // 107 ENOTCONN
    TimedOut, // 110 ETIMEDOUT
    ConnectionRefused, // 111 ECONNREFUSED
    HostUnreachable,
    AlreadyInProgress, // 114 EALREADY
    InProgress, // 115 EINPROGRESS
    Canceled, // 125 ECANCELED
    Unexpected,
};

/// Decode the return value of a raw syscall (`usize`) into `SysError!usize`.
/// Negative values in [-4095, -1] are -errno; everything else is a result.
pub fn check(r: usize) SysError!usize {
    const signed: isize = @bitCast(r);
    if (signed < 0 and signed >= -4095) return fromErrno(@intCast(-signed));
    return r;
}

pub fn fromErrno(v: i32) SysError {
    return switch (v) {
        1 => error.PermissionDenied,
        2 => error.FileNotFound,
        4 => error.Interrupted,
        5 => error.InputOutput,
        8 => error.NotExecutable,
        9 => error.BadFileDescriptor,
        11 => error.WouldBlock,
        12 => error.OutOfMemory,
        13 => error.AccessDenied,
        14 => error.Fault,
        16 => error.Busy,
        17 => error.AlreadyExists,
        19 => error.NoDevice,
        20 => error.NotDirectory,
        21 => error.IsDirectory,
        22 => error.InvalidArgument,
        23 => error.TooManySystemOpenFiles,
        24 => error.TooManyOpenFiles,
        28 => error.NoSpaceLeft,
        32 => error.BrokenPipe,
        36 => error.NameTooLong,
        38 => error.NotSupported,
        39 => error.NotEmpty,
        61 => error.NoData,
        71 => error.ProtocolError,
        95 => error.OperationNotSupported,
        97 => error.AddressFamilyNotSupported,
        98 => error.AddressInUse,
        99 => error.AddressNotAvailable,
        101 => error.NetworkUnreachable,
        103 => error.ConnectionAborted,
        104 => error.ConnectionReset,
        106 => error.AlreadyConnected,
        107 => error.NotConnected,
        110 => error.TimedOut,
        111 => error.ConnectionRefused,
        113 => error.HostUnreachable,
        114 => error.AlreadyInProgress,
        115 => error.InProgress,
        125 => error.Canceled,
        else => error.Unexpected,
    };
}

/// Numeric errno for a `SysError` (-1 for `.Unexpected`).
pub fn code(err: SysError) i32 {
    return switch (err) {
        error.PermissionDenied => 1,
        error.FileNotFound => 2,
        error.Interrupted => 4,
        error.InputOutput => 5,
        error.NotExecutable => 8,
        error.BadFileDescriptor => 9,
        error.WouldBlock => 11,
        error.OutOfMemory => 12,
        error.AccessDenied => 13,
        error.Fault => 14,
        error.Busy => 16,
        error.AlreadyExists => 17,
        error.NoDevice => 19,
        error.NotDirectory => 20,
        error.IsDirectory => 21,
        error.InvalidArgument => 22,
        error.TooManySystemOpenFiles => 23,
        error.TooManyOpenFiles => 24,
        error.NoSpaceLeft => 28,
        error.BrokenPipe => 32,
        error.NameTooLong => 36,
        error.NotSupported => 38,
        error.NotEmpty => 39,
        error.NoData => 61,
        error.ProtocolError => 71,
        error.OperationNotSupported => 95,
        error.AddressFamilyNotSupported => 97,
        error.AddressInUse => 98,
        error.AddressNotAvailable => 99,
        error.NetworkUnreachable => 101,
        error.ConnectionAborted => 103,
        error.ConnectionReset => 104,
        error.AlreadyConnected => 106,
        error.NotConnected => 107,
        error.TimedOut => 110,
        error.ConnectionRefused => 111,
        error.HostUnreachable => 113,
        error.AlreadyInProgress => 114,
        error.InProgress => 115,
        error.Canceled => 125,
        error.Unexpected => -1,
    };
}
