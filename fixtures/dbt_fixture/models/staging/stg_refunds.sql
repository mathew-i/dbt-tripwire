-- Staging: renames only.
select
    refund_id,
    order_id,
    payment_id,
    amount as refund_amount,
    reason,
    refunded_at
from {{ source('shop', 'refunds') }}
