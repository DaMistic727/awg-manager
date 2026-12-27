//! Доменный API FIRC `/api/m/firc/v1/...`: привратник B15–B20/B32 над
//! существующим прокси (`proxy.rs`). Пакет и владелец читаются в момент
//! запроса; отказ до сокета не публикует `firc.data`.

use awgm_mod_firc::proxy;
use awgm_mod_firc::{Failure, MINIMUM_VERSION, Owner, PackageInfo, detect};
use awgm_proto::error::Code;
use awgm_proto::fail::Fail;
use axum::extract::{Request, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};

use crate::api::St;

/// Вход общего маршрута `/api/m/firc/{*rest}`: семейство `/v1*` — прокси,
/// остальное — обычный `not_found` модуля.
pub async fn route(State(st): State<St>, req: Request) -> Response {
    if !req.uri().path().starts_with("/api/m/firc/v1") {
        return Fail::common(Code::NotFound, "нет такого пути").into_response();
    }
    handle(&st, req).await
}

async fn handle(st: &St, req: Request) -> Response {
    let method = req.method().as_str().to_owned();
    if proxy::classify(req.uri().path(), &method).is_err() {
        return st.proxy.handle(req, &st.core).await;
    }
    if req.headers().contains_key(header::UPGRADE) {
        return st.proxy.handle(req, &st.core).await;
    }
    match gate(st, &method) {
        Ok(()) => st.proxy.handle(req, &st.core).await,
        Err(failure) => crate::api::to_fail(failure).into_response(),
    }
}

fn gate(st: &St, method: &str) -> Result<(), Failure> {
    let info = detect(&st.root, MINIMUM_VERSION).map_err(|error| Failure::internal(error.to_string()))?;
    if !matches!(info, PackageInfo::Ready { .. }) {
        return Err(Failure::not_ready(&info));
    }
    if method != "GET" && st.manager.owner() == Owner::User {
        return Err(Failure::owner_user("изменение данных FIRC"));
    }
    if st.lock.status().busy {
        return Err(Failure::busy());
    }
    Ok(())
}
