-- Mart: anti-join.
select
    o.order_id,
    o.customer_id,
    o.order_date
from {{ ref('stg_orders') }} as o
-- UNSAFE 1: both keys nullable. UNSAFE 2: orders is the "one" side.
left join {{ ref('stg_refunds') }} as r on o.order_id = r.order_id
-- SAFE 5: IS NULL on the right table is the anti-join pattern, not a filter.
where r.refund_id is null
