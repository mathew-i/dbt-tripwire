-- Staging: pass-through, renames, UPPER (NULL-preserving).
select
    order_id,
    customer_id,
    order_date,
    upper(status) as status,
    amount as order_amount,
    discount,
    shipping_fee,
    coupon_code
from {{ source('shop', 'orders') }}
