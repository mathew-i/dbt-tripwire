-- Intermediate: UNION ALL of two sources of money movements.
select
    payment_id as event_id,
    order_id,
    'payment' as event_type,
    payment_amount as amount,
    paid_at as event_at
from {{ ref('stg_payments') }}

union all

select
    refund_id as event_id,
    order_id,
    'refund' as event_type,
    -refund_amount as amount,
    refunded_at as event_at
from {{ ref('stg_refunds') }}
