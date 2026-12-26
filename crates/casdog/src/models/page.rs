use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};

#[derive(Debug, serde::Serialize, salvo::oapi::ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
}

pub struct PageQuery {
    pub limit: i64,
    pub search: String,
    pub before: Option<DateTime<Utc>>,
    pub id: String,
}
impl PageQuery {
    pub fn new(q: Option<String>, cursor: Option<String>, limit: Option<i64>) -> AppResult<Self> {
        let invalid = || AppError::Validation("Invalid list cursor or page size".into());
        let limit = limit.unwrap_or(20);
        let search = q.unwrap_or_default().trim().to_owned();
        if !(1..=100).contains(&limit) || search.len() > 256 {
            return Err(invalid());
        }
        let (before, id) = match cursor {
            None => (None, String::new()),
            Some(value) => {
                let (time, id) = value.split_once(':').ok_or_else(invalid)?;
                if id.is_empty() {
                    return Err(invalid());
                }
                (
                    Some(
                        DateTime::from_timestamp_micros(time.parse().map_err(|_| invalid())?)
                            .ok_or_else(invalid)?,
                    ),
                    id.to_owned(),
                )
            }
        };
        Ok(Self {
            limit,
            search,
            before,
            id,
        })
    }
    pub fn page<T>(&self, mut items: Vec<T>, key: impl Fn(&T) -> (DateTime<Utc>, &str)) -> Page<T> {
        let next_cursor = if items.len() > self.limit as usize {
            items.truncate(self.limit as usize);
            items.last().map(|v| {
                let (time, id) = key(v);
                format!("{}:{id}", time.timestamp_micros())
            })
        } else {
            None
        };
        Page {
            items,
            next_cursor,
            total: None,
        }
    }
}
