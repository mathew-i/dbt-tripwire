-- Staging: renames, LOWER (NULL-preserving).
-- The IS NOT NULL filter is planted on purpose: order_id here is "guarded by filter".
select
    payment_id,
    order_id,
    lower(payment_method) as payment_method,
    amount as payment_amount,
    fee as payment_fee,
    paid_at
from {{ source('shop', 'payments') }}
where order_id is not null
