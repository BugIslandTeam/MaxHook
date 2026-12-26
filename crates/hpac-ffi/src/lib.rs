use std::ffi::{CStr, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};

pub(crate) fn run_cabi_boundary_with<R>(fallback: R, body: impl FnOnce() -> R) -> R {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(fallback)
}

fn run_cabi_boundary(body: impl FnOnce()) {
    run_cabi_boundary_with((), body);
}

#[unsafe(no_mangle)]
pub extern "C" fn hpac_init() {
    run_cabi_boundary(|| {
        hpac_runtime::global::init();
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hpac_accept(token_utf8: *const c_char) {
    run_cabi_boundary(|| {
        if token_utf8.is_null() {
            return;
        }

        let Ok(raw) = (unsafe { CStr::from_ptr(token_utf8) }).to_str() else {
            return;
        };

        let _ = hpac_runtime::global::accept(raw);
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn hpac_logout() {
    run_cabi_boundary(|| {
        let _ = hpac_runtime::global::logout();
    });
}
