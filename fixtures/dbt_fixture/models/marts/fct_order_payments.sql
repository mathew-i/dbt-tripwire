-- Mart: 1:N join orders -> payments.
select
    o.order_id,
    o.order_date,
    p.payment_id,
    p.payment_method,
    -- UNSAFE 22: both operands come from the nullable side of the LEFT JOIN.
    p.payment_amount - p.payment_fee as net_payment,
    -- SAFE 22: both operands wrapped in IFNULL.
    ifnull(p.payment_amount, 0) - ifnull(p.payment_fee, 0) as net_payment_safe
from {{ ref('stg_orders') }} as o
-- UNSAFE 1: both keys nullable. UNSAFE 2: orders is the "one" side (1:N).
left join {{ ref('stg_payments') }} as p on o.order_id = p.order_id
-- UNSAFE 5: filter on the right table turns the LEFT JOIN into an INNER JOIN.
where p.payment_method = 'card'
