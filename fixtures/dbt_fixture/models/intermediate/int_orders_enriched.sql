-- Intermediate: computed amounts, COALESCE.
select
    order_id,
    customer_id,
    order_date,
    status,
    order_amount,
    coalesce(discount, 0) as discount,
    -- UNSAFE 21: order_amount and shipping_fee are nullable.
    order_amount + shipping_fee as gross_amount,
    -- SAFE 21: both operands wrapped in COALESCE.
    coalesce(order_amount, 0) + coalesce(shipping_fee, 0) as gross_amount_safe,
    -- SAFE 21: date + interval.
    order_date + interval 30 day as due_date,
    -- SAFE 22: date - interval.
    order_date - interval 1 day as cutoff_date,
    coupon_code
from {{ ref('stg_orders') }}
where
    -- UNSAFE 17: NULL status rows are dropped too.
    status <> 'CANCELLED'
    -- SAFE 17: NULL is kept explicitly.
    and (coupon_code <> 'TEST' or coupon_code is null)
