use sqlx::PgPool;

use crate::error::{AppError, AppResult};
use crate::models::{Payment, PaymentResponse};

pub struct PaymentService;

impl PaymentService {
    pub async fn list(
        pool: &PgPool,
        owner: Option<&str>,
        page: i64,
        page_size: i64,
    ) -> AppResult<(Vec<PaymentResponse>, i64)> {
        let offset = (page - 1) * page_size;

        let payments: Vec<Payment> = if let Some(owner) = owner {
            sqlx::query_as(
                r#"
                SELECT id, owner, name, display_name, description, provider_id, payment_type,
                       product_id, product_name, user_id, amount, currency, state, message,
                       out_order_id, pay_url, invoice_url, return_url, is_deleted, created_at, updated_at
                FROM payments
                WHERE owner = $1 AND is_deleted = false
                ORDER BY created_at DESC
                LIMIT $2 OFFSET $3
                "#,
            )
            .bind(owner)
            .bind(page_size)
            .bind(offset)
            .fetch_all(pool)
            .await?
        } else {
            sqlx::query_as(
                r#"
                SELECT id, owner, name, display_name, description, provider_id, payment_type,
                       product_id, product_name, user_id, amount, currency, state, message,
                       out_order_id, pay_url, invoice_url, return_url, is_deleted, created_at, updated_at
                FROM payments
                WHERE is_deleted = false
                ORDER BY created_at DESC
                LIMIT $1 OFFSET $2
                "#,
            )
            .bind(page_size)
            .bind(offset)
            .fetch_all(pool)
            .await?
        };

        let total: i64 = if let Some(owner) = owner {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM payments WHERE owner = $1 AND is_deleted = false",
            )
            .bind(owner)
            .fetch_one(pool)
            .await?
        } else {
            sqlx::query_scalar("SELECT COUNT(*) FROM payments WHERE is_deleted = false")
                .fetch_one(pool)
                .await?
        };

        Ok((payments.into_iter().map(|p| p.into()).collect(), total))
    }

    pub async fn get_by_id(pool: &PgPool, id: &str) -> AppResult<PaymentResponse> {
        let payment: Payment = sqlx::query_as(
            r#"
            SELECT id, owner, name, display_name, description, provider_id, payment_type,
                   product_id, product_name, user_id, amount, currency, state, message,
                   out_order_id, pay_url, invoice_url, return_url, is_deleted, created_at, updated_at
            FROM payments
            WHERE id = $1 AND is_deleted = false
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("Payment not found".to_string()))?;

        Ok(payment.into())
    }
}
