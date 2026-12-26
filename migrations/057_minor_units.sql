-- One-time conversion. Do not silently round historical balances.
BEGIN;
CREATE FUNCTION pg_temp.hundredths(n numeric) RETURNS bigint LANGUAGE plpgsql STRICT AS $$
BEGIN
 IF n * 100 <> trunc(n * 100) OR abs(n) > 9000000000000 THEN
   RAISE EXCEPTION 'Inexact or out-of-range historical monetary value %', n;
 END IF;
 RETURN (n * 100)::bigint;
END $$;
ALTER TABLE users
 ALTER COLUMN balance TYPE bigint USING pg_temp.hundredths(balance::text::numeric),
 ADD CHECK (balance BETWEEN -900000000000000 AND 900000000000000),
 ALTER COLUMN balance_credit TYPE bigint USING pg_temp.hundredths(balance_credit::text::numeric),
 ADD CHECK (balance_credit BETWEEN -900000000000000 AND 900000000000000);
ALTER TABLE organizations
 ALTER COLUMN org_balance TYPE bigint USING pg_temp.hundredths(org_balance::text::numeric),
 ADD CHECK (org_balance BETWEEN -900000000000000 AND 900000000000000),
 ALTER COLUMN user_balance TYPE bigint USING pg_temp.hundredths(user_balance::text::numeric),
 ADD CHECK (user_balance BETWEEN -900000000000000 AND 900000000000000),
 ALTER COLUMN balance_credit TYPE bigint USING pg_temp.hundredths(balance_credit::text::numeric),
 ADD CHECK (balance_credit BETWEEN -900000000000000 AND 900000000000000);
ALTER TABLE products
 ALTER COLUMN price TYPE bigint USING pg_temp.hundredths(price::text::numeric),
 ADD CHECK (price BETWEEN 0 AND 900000000000000);
ALTER TABLE plans
 ALTER COLUMN price_per_month TYPE bigint USING pg_temp.hundredths(price_per_month::text::numeric),
 ADD CHECK (price_per_month BETWEEN 0 AND 900000000000000),
 ALTER COLUMN price_per_year TYPE bigint USING pg_temp.hundredths(price_per_year::text::numeric),
 ADD CHECK (price_per_year BETWEEN 0 AND 900000000000000);
ALTER TABLE transactions
 ALTER COLUMN amount TYPE bigint USING pg_temp.hundredths(amount::text::numeric),
 ADD CHECK (amount BETWEEN -900000000000000 AND 900000000000000),
 ALTER COLUMN balance TYPE bigint USING pg_temp.hundredths(balance::text::numeric),
 ADD CHECK (balance BETWEEN -900000000000000 AND 900000000000000);
ALTER TABLE payments
 ALTER COLUMN amount TYPE bigint USING pg_temp.hundredths(amount::text::numeric),
 ADD CHECK (amount BETWEEN 0 AND 900000000000000);
ALTER TABLE orders
 ALTER COLUMN price TYPE bigint USING pg_temp.hundredths(price::text::numeric),
 ADD CHECK (price BETWEEN 0 AND 900000000000000);
ALTER TABLE coupon_usages
 ALTER COLUMN amount TYPE bigint USING pg_temp.hundredths(amount::text::numeric),
 ADD CHECK (amount BETWEEN 0 AND 900000000000000);
UPDATE products p SET recharge_options=(
 SELECT jsonb_agg(pg_temp.hundredths(x::numeric) ORDER BY i)
 FROM jsonb_array_elements_text(p.recharge_options) WITH ORDINALITY AS a(x,i)
) WHERE jsonb_array_length(recharge_options)>0;
UPDATE coupons c SET data=data || (
 SELECT jsonb_object_agg(k,pg_temp.hundredths(coalesce((data->>k)::numeric,0)))
 FROM unnest(ARRAY['discount','minOrderAmount','maxDiscount']) k
);
COMMIT;
