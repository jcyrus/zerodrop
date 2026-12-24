//! Redirects to the install scripts, shared by both server entry points so the
//! `/install` one-liners work regardless of which binary is deployed.

use axum::response::Redirect;

const INSTALL_SH_URL: &str =
    "https://raw.githubusercontent.com/jcyrus/zerodrop/main/install.sh";
const INSTALL_PS1_URL: &str =
    "https://raw.githubusercontent.com/jcyrus/zerodrop/main/install.ps1";

/// Redirect to the shell install script (macOS / Linux).
pub async fn sh() -> Redirect {
    Redirect::temporary(INSTALL_SH_URL)
}

/// Redirect to the PowerShell install script (Windows).
pub async fn ps1() -> Redirect {
    Redirect::temporary(INSTALL_PS1_URL)
}
