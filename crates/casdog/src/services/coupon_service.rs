use crate::error::{AppError, AppResult};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
pub(crate) fn invalid(s: &str) -> AppError {
    AppError::Validation(s.into())
}
pub(crate) fn string<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}
pub(crate) fn required(v: &Value, key: &str) -> AppResult<String> {
    string(v, key)
        .map(str::to_owned)
        .ok_or_else(|| invalid(&format!("{key} is required")))
}
pub(crate) fn coupon_view(row: Value) -> Value {
    let mut data = row.get("data").cloned().unwrap_or_else(|| json!({}));
    for (from, to) in [
        ("id", "id"),
        ("owner", "owner"),
        ("name", "name"),
        ("code", "code"),
        ("used_count", "usedCount"),
        ("created_at", "createdTime"),
        ("updated_at", "updatedTime"),
    ] {
        data[to] = row[from].clone();
    }
    data
}
pub(crate) fn integer(v: &Value, key: &str) -> AppResult<i64> {
    let n = match v.get(key) {
        None | Some(Value::Null) => 0,
        Some(n) => n
            .as_i64()
            .ok_or_else(|| invalid("Integer coupon limit expected"))?,
    };
    if n >= 0 {
        Ok(n)
    } else {
        Err(invalid("Coupon limits cannot be negative"))
    }
}
pub(crate) fn date(v: &Value, key: &str) -> AppResult<Option<DateTime<Utc>>> {
    if v.get(key)
        .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return Err(invalid("Coupon validity must be an RFC3339 string"));
    }
    string(v, key)
        .map(|s| {
            DateTime::parse_from_rfc3339(s)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| invalid("Invalid coupon validity timestamp"))
        })
        .transpose()
}
pub(crate) fn coupon_config(mut value: Value) -> AppResult<Value> {
    if !value.is_object() {
        return Err(invalid("Coupon must be an object"));
    }
    for key in ["owner", "name", "code"] {
        let s = required(&value, key)?;
        if s.len() > 100 {
            return Err(invalid("Coupon identity exceeds 100 bytes"));
        }
    }
    let kind = string(&value, "discountType")
        .unwrap_or("percentage")
        .to_owned();
    if !matches!(kind.as_str(), "percentage" | "fixed") {
        return Err(invalid("Unknown discount type"));
    }
    let discount = integer(&value, "discount")?;
    if kind == "percentage" && discount > 10_000 {
        return Err(invalid("Percentage must not exceed 10000 basis points"));
    }
    super::ProductService::validate_price(discount, false)?;
    value["discountType"] = json!(kind);
    value["discount"] = json!(discount);
    for key in ["maxDiscount", "minOrderAmount"] {
        value[key] = json!(integer(&value, key)?);
        super::ProductService::validate_price(integer(&value, key)?, false)?;
    }
    for key in ["quantity", "maxUsagePerUser"] {
        value[key] = json!(integer(&value, key)?);
    }
    let scope = string(&value, "scope").unwrap_or("universal").to_owned();
    if !matches!(scope.as_str(), "universal" | "product" | "user") {
        return Err(invalid("Unknown coupon scope"));
    }
    value["scope"] = json!(scope);
    for key in ["products", "users"] {
        if value.get(key).is_none() {
            value[key] = json!([]);
        }
        if !value[key]
            .as_array()
            .is_some_and(|a| a.iter().all(|v| v.as_str().is_some()))
        {
            return Err(invalid("Coupon scope lists must contain strings"));
        }
    }
    let state = string(&value, "state").unwrap_or("Active").to_owned();
    if !matches!(state.as_str(), "Active" | "Inactive" | "Expired") {
        return Err(invalid("Unknown coupon state"));
    }
    value["state"] = json!(state);
    if let (Some(start), Some(end)) = (date(&value, "startTime")?, date(&value, "expireTime")?) {
        if start >= end {
            return Err(invalid("Coupon expiration must follow start time"));
        }
    }
    for key in ["id", "createdTime", "updatedTime", "usedCount"] {
        value.as_object_mut().unwrap().remove(key);
    }
    Ok(value)
}
pub(crate) async fn coupon_discount(
    tx: &mut Transaction<'_, Postgres>,
    owner: &str,
    code: &str,
    user_id: &str,
    user_name: &str,
    products: &[String],
    amount: i64,
    currency: &str,
) -> AppResult<(Value, i64)> {
    let row: Value = sqlx::query_scalar(
        "SELECT to_jsonb(t) FROM coupons t WHERE owner=$1 AND code=$2 FOR UPDATE",
    )
    .bind(owner)
    .bind(code)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| invalid("Coupon code is invalid"))?;
    let coupon = coupon_view(row.clone());
    let now = Utc::now();
    if string(&coupon, "state") != Some("Active")
        || date(&coupon, "startTime")?.is_some_and(|t| t > now)
        || date(&coupon, "expireTime")?.is_some_and(|t| t <= now)
    {
        return Err(invalid("Coupon is not active in this period"));
    }
    let (reserved, mine): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*),COUNT(*) FILTER(WHERE user_id=$2) FROM coupon_usages WHERE coupon_id=$1",
    )
    .bind(required(&row, "id")?)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    let limit = integer(&coupon, "quantity")?;
    let user_limit = integer(&coupon, "maxUsagePerUser")?;
    if (limit > 0 && reserved >= limit) || (user_limit > 0 && mine >= user_limit) {
        return Err(invalid("Coupon usage limit reached"));
    }
    let matches = |field: &str, needle: &str| {
        coupon[field]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(needle)))
    };
    match string(&coupon, "scope") {
        Some("universal") => {}
        Some("user") if matches("users", user_name) || matches("users", user_id) => {}
        Some("product") if products.iter().any(|p| matches("products", p)) => {}
        _ => return Err(invalid("Coupon does not apply to this user/product")),
    }
    let cents = |k: &str| integer(&coupon, k);
    if amount < cents("minOrderAmount")?
        || string(&coupon, "currency").is_some_and(|c| c != currency)
    {
        return Err(invalid("Coupon currency or minimum amount does not match"));
    }
    let discount = super::money::coupon(
        currency,
        amount,
        cents("discount")?,
        string(&coupon, "discountType") == Some("percentage"),
        cents("maxDiscount")?,
    )?;
    Ok((coupon, discount))
}
