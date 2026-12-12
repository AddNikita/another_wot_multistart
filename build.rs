//! Embeds the application manifest into the Windows executable.
//!
//! The manifest is *required*, not cosmetic, and it asks for exactly two things:
//!
//! * `requestedExecutionLevel level="asInvoker"` keeps the process at the caller's integrity
//!   level and stops Windows from applying the installer-detection heuristic, which would
//!   otherwise demand an elevation prompt. The monitor never needs more rights than the user
//!   already has (plan §2, §3).
//! * `dpiAware true/pm` marks the process DPI aware, so no display-scaling shim is injected.
//!
//! A silently missing manifest would mean a possible UAC prompt at runtime, so build
//! failures are fatal (`manifest_required`).

fn main() {
    println!("cargo:rerun-if-changed=resources/another_wot_multistart.rc");
    println!("cargo:rerun-if-changed=resources/another_wot_multistart.manifest");

    // On a non-Windows host this resolves `x86_64-w64-mingw32-windres` from `PATH` for the
    // `*-windows-gnu` target and is a no-op for host builds (see embed-resource docs).
    embed_resource::compile("resources/another_wot_multistart.rc", embed_resource::NONE)
        .manifest_required()
        .unwrap_or_else(|err| panic!("embedding the application manifest failed: {err}"));
}
