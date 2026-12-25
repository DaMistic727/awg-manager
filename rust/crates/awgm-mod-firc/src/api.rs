//! API модуля FIRC за прокси ядра (B15, B16, B39). Здесь — статус интеграции
//! и операции жизненного цикла владельца (B32, B36, B7, B25); прокси `/v1/*`
//! подключается отдельно и в D2 не зовётся.

use std::path::PathBuf;
use std::sync::Arc;

use awgm_mod_firc::{
    Action, Failure, MINIMUM_VERSION, Manager, OpLock, PackageInfo, UnsupportedReason, detect,
};
use awgm_proto::error::{Code, ErrorBody};
use awgm_proto::{HEADER_CORE_VERSION, VERSION};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde::Serialize;

pub const STATUS_PATH: &str = "/api/m/firc/status";

#[derive(Clone)]
pub struct St {
    /// Корень системы, под которым читается установка `/opt/lib/opkg` и
    /// `/opt/{bin,sbin}/fircd`; на роутере — `/`.
    pub root: PathBuf,
    pub manager: Manager,
    pub lock: Arc<OpLock>,
}

pub fn router(st: St) -> Router {
    Router::new()
        .route(STATUS_PATH, get(status))
        .route("/api/m/firc/adopt", post(adopt))
        .route("/api/m/firc/return", post(return_to_user))
        .route("/api/m/firc/enable", post(enable))
        .route("/api/m/firc/disable", post(disable))
        .route("/api/m/firc/restart", post(restart))
        .fallback(|| async { Fail::common(Code::NotFound, "нет такого пути") })
        .method_not_allowed_fallback(|| async { Fail::common(Code::MethodNotAllowed, "метод не поддерживается") })
        .layer(middleware::from_fn(same_version))
        .with_state(st)
}

/// Тело ошибки контракта (MODULES.md §0) со статусом.
pub struct Fail(StatusCode, ErrorBody);

impl Fail {
    fn common(code: Code, message: impl Into<String>) -> Fail {
        // Статусы `Code::status` — из стандартного диапазона.
        Fail(
            StatusCode::from_u16(code.status()).expect("статус Code годен"),
            ErrorBody::new(code, message),
        )
    }
}

impl From<Failure> for Fail {
    fn from(failure: Failure) -> Self {
        Fail(
            StatusCode::from_u16(failure.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            ErrorBody {
                code: failure.code,
                message: failure.message,
                details: failure.details,
            },
        )
    }
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

/// B9/B39: версия ядра в заголовке прокси — только своя; нет заголовка — тоже несовпадение.
async fn same_version(req: Request, next: Next) -> Response {
    let got = req.headers().get(HEADER_CORE_VERSION).and_then(|v| v.to_str().ok());
    if got != Some(VERSION) {
        let msg = format!("версия ядра {}, модуля {VERSION}", got.unwrap_or("не указана"));
        return Fail::common(Code::VersionMismatch, msg).into_response();
    }
    next.run(req).await
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusOut {
    /// `absent|ready|unsupported` (B4).
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    min_version: &'static str,
    /// Причина неподдержки пакета (B4/B39).
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// Владелец FIRC (B32): `user` или `awgm`.
    owner: awgm_mod_firc::Owner,
    /// Принадлежащий модулю `fircd` запущен и готов.
    running: bool,
    /// Последняя ошибка интеграции (процесс/жизненный цикл).
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    /// Состояние изменяющей операции (B33).
    op: awgm_mod_firc::OpStatus,
}

/// B39: состояние пакета читается при каждом запросе, без кэша (B12).
async fn status(State(st): State<St>) -> Result<Json<StatusOut>, Fail> {
    let info = detect(&st.root, MINIMUM_VERSION).map_err(|e| Fail::common(Code::Internal, e.to_string()))?;
    let (state, version, reason) = match info {
        PackageInfo::Absent => ("absent", None, None),
        PackageInfo::Ready { version } => ("ready", Some(version), None),
        PackageInfo::Unsupported(reason) => {
            let version = match &reason {
                UnsupportedReason::VersionBelowMinimum { version, .. } if !version.is_empty() => Some(version.clone()),
                _ => None,
            };
            ("unsupported", version, Some(reason.to_string()))
        }
    };
    let snapshot = st.manager.snapshot();
    Ok(Json(StatusOut {
        state,
        version,
        min_version: MINIMUM_VERSION,
        reason,
        owner: snapshot.owner,
        running: snapshot.running(),
        last_error: snapshot.last_error,
        op: st.lock.status(),
    }))
}

async fn operation(
    st: St,
    action: Action,
    run: fn(&Manager) -> Result<(), Failure>,
) -> Result<StatusCode, Fail> {
    let guard = st
        .lock
        .begin_owned(action)
        .ok_or_else(|| Fail::from(Failure::busy()))?;
    let manager = st.manager.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        let result = run(&manager);
        if let Err(error) = &result {
            guard.fail(error.to_string());
        }
        drop(guard);
        result
    })
    .await
    .map_err(|error| Fail::from(Failure::internal(format!("операция {action:?}: {error}"))))?;
    result.map(|()| StatusCode::NO_CONTENT).map_err(Fail::from)
}

async fn adopt(State(st): State<St>) -> Result<StatusCode, Fail> {
    operation(st, Action::Adopt, Manager::adopt).await
}

async fn return_to_user(State(st): State<St>) -> Result<StatusCode, Fail> {
    operation(st, Action::Return, Manager::return_to_user).await
}

async fn enable(State(st): State<St>) -> Result<StatusCode, Fail> {
    operation(st, Action::Enable, Manager::enable).await
}

async fn disable(State(st): State<St>) -> Result<StatusCode, Fail> {
    operation(st, Action::Disable, Manager::disable).await
}

async fn restart(State(st): State<St>) -> Result<StatusCode, Fail> {
    operation(st, Action::Restart, Manager::restart).await
}
