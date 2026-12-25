//! Файл данных модуля FIRC (MODULES.md §5): `{"schema":1}` и владелец FIRC (B32).
//!
//! Служебные данные AWGM; конфигурации и секретов FIRC здесь нет (B2, B13).

use serde::{Deserialize, Serialize};

/// Версия схемы файла данных; совпадает с `schema` манифеста.
pub const FIRC_SCHEMA: u32 = 1;

/// Кто управляет FIRC (B32): пользователь через `S99firc` или AWGM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Owner {
    #[default]
    User,
    Awgm,
}

impl Owner {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Awgm => "awgm",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Data {
    /// Сверяет `awgm_store::load`; правке недоступна.
    schema: u32,
    /// Отсутствие записи в старом файле означает владельца-пользователя (B32).
    #[serde(default)]
    pub owner: Owner,
}

impl Default for Data {
    fn default() -> Data {
        Data {
            schema: FIRC_SCHEMA,
            owner: Owner::User,
        }
    }
}
