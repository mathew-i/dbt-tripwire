-- Mart: window over a UNION ALL model.
select
    event_id,
    order_id,
    event_type,
    amount,
    -- UNSAFE 58: order_id comes from two UNION ALL branches, both nullable.
    sum(amount) over (partition by order_id order by event_at) as running_balance
from {{ ref('int_payment_events') }}
