// SPDX-FileCopyrightText: 2025 Sven Shi
// SPDX-License-Identifier: GPL-3.0-or-later

//! OxiDNS binary entry point.
//!
//! The binary is intentionally thin: it parses CLI arguments and delegates to
//! either foreground runtime startup or operating-system service management.

use oxidns::cli;
use oxidns::infra::error::Result;

#[cfg(all(
    not(target_env = "msvc"),
    target_pointer_width = "64",
    not(feature = "hotpath-alloc")
))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(
    not(target_env = "msvc"),
    target_pointer_width = "64",
    not(feature = "hotpath-alloc")
))]
fn configure_allocator() {
    // Guard against upstream `mi_option_e` enum layout changes across
    // `libmimalloc-sys` upgrades.
    const _: () = assert!(libmimalloc_sys::_mi_option_last == 47);

    // mimalloc v3 option indices (from bundled mimalloc/v3/include/mimalloc.h):
    // - arena_eager_commit = 4: commit arena memory on demand for lean RSS
    // - purge_delay = 15: purge freed OS pages after 10 ms (default 1000 ms)
    // - arena_purge_mult = 24: arena purge delay is `purge_delay` times this;
    //   pinned to 1 (the current v3 default) so arenas also purge after 10 ms
    const MI_OPTION_ARENA_EAGER_COMMIT: libmimalloc_sys::mi_option_t = 4;
    const MI_OPTION_PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;
    const MI_OPTION_ARENA_PURGE_MULT: libmimalloc_sys::mi_option_t = 24;

    // Use `mi_option_set_default` so explicit `MIMALLOC_*` environment
    // overrides set by operators remain respected.
    // SAFETY: Option indices are validated for the bundled mimalloc v3 ABI.
    unsafe {
        libmimalloc_sys::mi_option_set_default(MI_OPTION_ARENA_EAGER_COMMIT, 0);
        libmimalloc_sys::mi_option_set_default(MI_OPTION_PURGE_DELAY, 10);
        libmimalloc_sys::mi_option_set_default(MI_OPTION_ARENA_PURGE_MULT, 1);
    }
}

fn main() -> Result<()> {
    #[cfg(all(
        not(target_env = "msvc"),
        target_pointer_width = "64",
        not(feature = "hotpath-alloc")
    ))]
    configure_allocator();

    #[cfg(windows)]
    if oxidns::infra::service::try_dispatch_windows_service()? {
        return Ok(());
    }

    cli::run_from_args()
}
