//! B15/B16/B19: точный список маршрутов существующего API FIRC 0.10.0.

use awgm_mod_firc::proxy::{RouteError, classify};

const FIRC_0100_PATHS: &[&str] = &[
    "/groups",
    "/groups/d663876a",
    "/groups/d663876a/icon",
    "/groups/d663876a/move-up",
    "/groups/d663876a/rules",
    "/groups/d663876a/rules/rule-1",
    "/groups/list/catalog",
    "/groups/list/preview",
    "/groups/d663876a/lists/list-1/rules",
    "/groups/d663876a/lists/list-1/sync",
    "/groups/d663876a/sync",
    "/groups/d663876a/sync/events",
    "/tunnels",
    "/tunnels/t-1",
    "/tunnels/state",
    "/tunnels/headers",
    "/tunnels/preview",
    "/tunnels/probe",
    "/tunnels/speedtest",
    "/tunnels/t-1/refresh",
    "/tunnels/t-1/restart",
    "/tunnels/t-1/desync",
    "/tunnels/t-1/desync/clear",
    "/strategies",
    "/strategies/parse",
    "/strategies/my",
    "/strategy-check",
    "/strategy-files",
    "/strategy-files/quic.bin",
    "/strategy-finds",
    "/system/config/save",
    "/system/dnsproxy",
    "/system/settings",
    "/system/hosts",
    "/system/pool",
    "/system/policies",
    "/system/resolvers",
    "/system/netfilter",
    "/system/autolist",
    "/system/autolist/candidates/example.com/add",
    "/system/autolist/candidates/example.com/dismiss",
    "/system/autolist/addresses/192.0.2.1/dismiss",
    "/system/autolist/probe",
    "/system/autolist/check",
    "/system/events",
    "/system/dnsstats",
    "/system/capture",
    "/system/interfaces",
];

#[test]
fn b15_firc_0100_api_surface_is_allowed() {
    for path in FIRC_0100_PATHS {
        let raw = format!("/api/m/firc/v1{path}");
        let route = classify(&raw, "GET").unwrap_or_else(|e| panic!("{path}: {e:?}"));
        assert_eq!(route.upstream_path, format!("/api/v1{path}"));
        assert!(!route.mutating, "{path}");
        assert_eq!(route.sse, *path == "/groups/d663876a/sync/events", "{path}");
    }
}

// B19: POST и DELETE на `/strategy-check` не меняют настройки, а DELETE
// `/strategies/parse` удаляет стратегию с именем parse.
#[test]
fn b19_firc_0100_special_mutation_classes() {
    for (method, path, mutating) in [
        ("POST", "/tunnels/preview", false),
        ("POST", "/tunnels/probe", false),
        ("POST", "/tunnels/speedtest", true),
        ("POST", "/tunnels/t-1/refresh", true),
        ("POST", "/strategies/parse", false),
        ("DELETE", "/strategies/parse", true),
        ("POST", "/strategy-check", false),
        ("DELETE", "/strategy-check", false),
        ("POST", "/system/autolist/probe", true),
        ("POST", "/system/autolist/check", true),
        ("POST", "/system/config/save", true),
    ] {
        let route = classify(&format!("/api/m/firc/v1{path}"), method).unwrap_or_else(|e| panic!("{method} {path}: {e:?}"));
        assert_eq!(route.mutating, mutating, "{method} {path}");
    }
}

#[test]
fn b15_b16_outside_the_0100_surface_is_rejected() {
    for raw in [
        "/api/m/firc/v1/group",
        "/api/m/firc/v1/groupsx",
        "/api/m/firc/v1/tunnel",
        "/api/m/firc/v1/strategy",
        "/api/m/firc/v1/strategy-file",
        "/api/m/firc/v1/strategy-find",
        "/api/m/firc/v1/system/setting",
        "/api/m/firc/v1/system/eventsx",
        "/api/m/firc/v1/system/autolistx",
        "/api/m/firc/v1/system/config/save/extra",
        "/api/m/firc/v1/system/interfaces/extra",
        "/api/m/firc/v1/system/capture/extra",
        "/api/m/firc/v1/metrics",
    ] {
        assert_eq!(classify(raw, "GET"), Err(RouteError::NotFound), "{raw}");
    }
    for raw in [
        "/api/m/firc/v1/auth",
        "/api/m/firc/v1/auth/login",
        "/api/m/firc/v1/system/restart",
        "/api/m/firc/v1/system/restart/now",
        "/api/m/firc/v1/system/update",
        "/api/m/firc/v1/system/update/install",
        "/api/m/firc/v1/system/hooks",
        "/api/m/firc/v1/system/hooks/iflayer",
    ] {
        assert_eq!(classify(raw, "POST"), Err(RouteError::Forbidden), "{raw}");
    }
}
