use sqlx::PgPool;

use crate::error::{AppError, AppResult};
use crate::models::{Order, OrderResponse};

pub struct OrderService;

impl OrderService {
    pub async fn list(
        pool: &PgPool,
        owner: Option<&str>,
        state: Option<&str>,
        user: Option<&str>,
        page: i64,
        page_size: i64,
    ) -> AppResult<(Vec<OrderResponse>, i64)> {
        let offset = (page - 1) * page_size;

        let mut query = String::from(
            r#"
            SELECT id, owner, name, display_name, provider, product_name, product_display_name,
                   quantity, price, currency, state, tag, invoice_url, payment_id, payment_name,
                   return_url, "user", plan_name, pricing_name, error_text, is_deleted,
                   created_at, updated_at
            FROM orders
            WHERE is_deleted = false
            "#,
        );

        let mut conditions: Vec<String> = Vec::new();
        if owner.is_some() {
            conditions.push("owner = $1".to_string());
        }
        if state.is_some() {
            conditions.push(format!("state = ${}", conditions.len() + 1));
        }
        if user.is_some() {
            conditions.push(format!("\"user\" = ${}", conditions.len() + 1));
        }

        if !conditions.is_empty() {
            query.push_str(" AND ");
            query.push_str(&conditions.join(" AND "));
        }

        query.push_str(" ORDER BY created_at DESC LIMIT $");
        query.push_str(&(conditions.len() + 1).to_string());
        query.push_str(" OFFSET $");
        query.push_str(&(conditions.len() + 2).to_string());

        let mut q = sqlx::query_as::<_, Order>(&query);
        if let Some(o) = owner {
            q = q.bind(o);
        }
        if let Some(s) = state {
            q = q.bind(s);
        }
        if let Some(u) = user {
            q = q.bind(u);
        }
        q = q.bind(page_size).bind(offset);

        let orders = q.fetch_all(pool).await?;

        let mut count_query = String::from("SELECT COUNT(*) FROM orders WHERE is_deleted = false");
        if !conditions.is_empty() {
            count_query.push_str(" AND ");
            let count_conditions: Vec<String> = (1..=conditions.len())
                .map(|i| {
                    if i == 1 && owner.is_some() {
                        "owner = $1".to_string()
                    } else if (i == 2 && owner.is_some() || i == 1 && owner.is_none())
                        && state.is_some()
                    {
                        format!("state = ${}", i)
                    } else {
                        format!("\"user\" = ${}", i)
                    }
                })
                .collect();
            count_query.push_str(&count_conditions.join(" AND "));
        }

        let mut cq = sqlx::query_scalar::<_, i64>(&count_query);
        if let Some(o) = owner {
            cq = cq.bind(o);
        }
        if let Some(s) = state {
            cq = cq.bind(s);
        }
        if let Some(u) = user {
            cq = cq.bind(u);
        }

        let total = cq.fetch_one(pool).await?;

        Ok((orders.into_iter().map(|o| o.into()).collect(), total))
    }

    pub async fn get_by_id(pool: &PgPool, id: &str) -> AppResult<OrderResponse> {
        let order: Order = sqlx::query_as(
            r#"
            SELECT id, owner, name, display_name, provider, product_name, product_display_name,
                   quantity, price, currency, state, tag, invoice_url, payment_id, payment_name,
                   return_url, "user", plan_name, pricing_name, error_text, is_deleted,
                   created_at, updated_at
            FROM orders
            WHERE id = $1 AND is_deleted = false
            "#,
        )
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("Order not found".to_string()))?;

        Ok(order.into())
    }
}
