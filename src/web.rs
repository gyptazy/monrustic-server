//! Embedded web interface (single page application).

use axum::{
    extract::Path,
    http::{header, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use crate::AppState;

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
/// The logo in the accent blue of the dark theme (also the favicon) and of the light theme.
const LOGO_SVG: &str = include_str!("../web/logo.svg");
const LOGO_LIGHT_SVG: &str = include_str!("../web/logo-light.svg");
/// The tab icon for browsers without SVG favicons, and their default /favicon.ico request.
const FAVICON_ICO: &[u8] = include_bytes!("../web/favicon.ico");
const APPLE_TOUCH_ICON: &[u8] = include_bytes!("../web/apple-touch-icon.png");

/// Operating system logos (64x64 transparent PNGs), keyed by OS type id.
pub const OS_ICONS: &[(&str, &[u8])] = &[
    ("alma", include_bytes!("../web/os/alma.png")),
    ("alpine", include_bytes!("../web/os/alpine.png")),
    ("arch", include_bytes!("../web/os/arch.png")),
    ("artix", include_bytes!("../web/os/artix.png")),
    ("cachyos", include_bytes!("../web/os/cachyos.png")),
    ("debian", include_bytes!("../web/os/debian.png")),
    ("dragonflybsd", include_bytes!("../web/os/dragonflybsd.png")),
    ("elementary", include_bytes!("../web/os/elementary.png")),
    ("esx", include_bytes!("../web/os/esx.png")),
    ("fedora", include_bytes!("../web/os/fedora.png")),
    ("freebsd", include_bytes!("../web/os/freebsd.png")),
    ("kali", include_bytes!("../web/os/kali.png")),
    ("linux", include_bytes!("../web/os/linux.png")),
    ("mint", include_bytes!("../web/os/mint.png")),
    ("netapp", include_bytes!("../web/os/netapp.png")),
    ("netbsd", include_bytes!("../web/os/netbsd.png")),
    ("nixos", include_bytes!("../web/os/nixos.png")),
    ("omarchy", include_bytes!("../web/os/omarchy.png")),
    ("openbsd", include_bytes!("../web/os/openbsd.png")),
    ("opensuse", include_bytes!("../web/os/opensuse.png")),
    ("popos", include_bytes!("../web/os/popos.png")),
    ("proxmox", include_bytes!("../web/os/proxmox.png")),
    ("redhat", include_bytes!("../web/os/redhat.png")),
    ("rocky", include_bytes!("../web/os/rocky.png")),
    ("router", include_bytes!("../web/os/router.png")),
    ("storage", include_bytes!("../web/os/storage.png")),
    ("switch", include_bytes!("../web/os/switch.png")),
    ("tails", include_bytes!("../web/os/tails.png")),
    ("talos", include_bytes!("../web/os/talos.png")),
    ("truenas", include_bytes!("../web/os/truenas.png")),
    ("tuxedo", include_bytes!("../web/os/tuxedo.png")),
    ("ubuntu", include_bytes!("../web/os/ubuntu.png")),
    ("void", include_bytes!("../web/os/void.png")),
    ("windows", include_bytes!("../web/os/windows.png")),
    ("xcpng", include_bytes!("../web/os/xcpng.png")),
    ("zimaos", include_bytes!("../web/os/zimaos.png")),
];

fn asset(content_type: &'static str, body: impl IntoResponse) -> Response {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(|| async { asset("text/html; charset=utf-8", INDEX_HTML) }))
        .route("/assets/app.js", get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }))
        .route("/assets/app.css", get(|| async { asset("text/css; charset=utf-8", APP_CSS) }))
        .route("/assets/logo.svg", get(|| async { asset("image/svg+xml", LOGO_SVG) }))
        .route("/assets/logo-light.svg", get(|| async { asset("image/svg+xml", LOGO_LIGHT_SVG) }))
        // The tab icon under its own URL: browsers cache favicons apart from other images.
        .route("/assets/favicon.svg", get(|| async { asset("image/svg+xml", LOGO_SVG) }))
        .route("/favicon.ico", get(|| async { asset("image/x-icon", FAVICON_ICO) }))
        .route("/assets/apple-touch-icon.png", get(|| async { asset("image/png", APPLE_TOUCH_ICON) }))
        .route("/assets/os/{file}", get(os_icon))
}

async fn os_icon(Path(file): Path<String>) -> Response {
    let id = file.strip_suffix(".png").unwrap_or_default();
    match OS_ICONS.iter().find(|(name, _)| *name == id) {
        Some((_, png)) => ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "max-age=86400")], *png).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    res
}
