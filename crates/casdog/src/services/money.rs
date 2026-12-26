//! Checkout accepts two decimal places. Percentages are basis points.
//! Round non-negative discounts half up once, then apportion prefix totals.
use crate::error::{AppError, AppResult};
pub const LIMIT: i64 = 900_000_000_000_000;

pub fn minor(text: &str, positive: bool) -> AppResult<i64> {
    let invalid = || {
        AppError::Validation(
            "Expected a non-negative amount with at most two decimal places".into(),
        )
    };
    let (units, fraction) = text.split_once('.').unwrap_or((text, ""));
    if !units
        .bytes()
        .chain(fraction.bytes())
        .all(|b| b.is_ascii_digit())
        || fraction.len() > 2
    {
        return Err(invalid());
    }
    let cents = match fraction.len() {
        0 => 0,
        1 => fraction.parse::<i64>().map_err(|_| invalid())? * 10,
        _ => fraction.parse::<i64>().map_err(|_| invalid())?,
    };
    units
        .parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(100))
        .and_then(|n| n.checked_add(cents))
        .filter(|n| *n <= LIMIT && (!positive || *n > 0))
        .ok_or_else(invalid)
}
/// The ledger stores hundredths. Whole-unit currencies require a multiple
/// of 100 at every settlement boundary. Never approximate a finer unit.
pub fn quantum(currency: &str) -> AppResult<i64> {
    if currency.len() != 3 || !currency.bytes().all(|c| c.is_ascii_alphabetic()) {
        return Err(AppError::Validation("Invalid currency code".into()));
    }
    match currency.to_ascii_uppercase().as_str() {
        "BHD" | "IQD" | "JOD" | "KWD" | "LYD" | "OMR" | "TND" | "CLF" | "UYW" => Err(
            AppError::Validation("Unsupported currency precision".into()),
        ),
        "BIF" | "CLP" | "DJF" | "GNF" | "JPY" | "KMF" | "KRW" | "MGA" | "PYG" | "RWF" | "VND"
        | "VUV" | "XAF" | "XOF" | "XPF" | "ISK" | "UGX" => Ok(100),
        _ => Ok(1),
    }
}
pub fn check(currency: &str, amount: i64) -> AppResult<()> {
    if !(0..=LIMIT).contains(&amount) || amount % quantum(currency)? != 0 {
        return Err(AppError::Validation(
            "Amount does not match currency precision".into(),
        ));
    }
    Ok(())
}
pub fn coupon(currency: &str, total: i64, rate: i64, percentage: bool, cap: i64) -> AppResult<i64> {
    let step = quantum(currency)?;
    check(currency, total)?;
    check(currency, cap)?;
    if !percentage {
        check(currency, rate)?;
    }
    let rate = if percentage { rate } else { rate / step };
    Ok(discount(total / step, rate, percentage, cap / step)? * step)
}
pub fn discount(total: i64, rate: i64, percentage: bool, cap: i64) -> AppResult<i64> {
    if !(0..=LIMIT).contains(&total) || rate < 0 || cap < 0 || percentage && rate > 10_000 {
        return Err(AppError::Validation("Invalid discount".into()));
    }
    let amount = if percentage {
        ((i128::from(total) * i128::from(rate) + 5000) / 10_000) as i64
    } else {
        rate
    };
    Ok(total.min(if percentage && cap > 0 {
        amount.min(cap)
    } else {
        amount
    }))
}
pub fn prefix(total: i64, discount: i64, cumulative: i64) -> i64 {
    if total == 0 {
        0
    } else {
        (i128::from(discount) * i128::from(cumulative) / i128::from(total)) as i64
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decimals_and_half_cent() {
        assert!(check("JPY", 1).is_err());
        assert!(check("KWD", 100).is_err());
        assert_eq!(coupon("JPY", 100, 5000, true, 0).unwrap(), 100);
        assert_eq!(coupon("USD", 1, 5000, true, 0).unwrap(), 1);
        assert_eq!(minor("0.29", true).unwrap(), 29);
        assert!(minor("0.005", false).is_err());
        assert!(minor("9000000000000.01", false).is_err());
        assert_eq!(discount(1, 5000, true, 0).unwrap(), 1);
        assert_eq!(discount(29, 5000, true, 0).unwrap(), 15);
        assert_eq!(discount(LIMIT, 10000, true, 30).unwrap(), 30);
        assert!(discount(100, 10001, true, 0).is_err());
        for n in 0..=101 {
            let sum: i64 = (1..=101)
                .map(|i| prefix(101, n, i) - prefix(101, n, i - 1))
                .sum();
            assert_eq!(sum, n);
        }
    }
}
