-- Mart: N:M join payments <-> refunds on order_id.
select
    p.payment_id,
    r.refund_id,
    p.order_id,
    r.reason
from {{ ref('stg_payments') }} as p
-- SAFE 1: IS NOT DISTINCT FROM. SAFE 2: neither side is "one" (N:M).
inner join {{ ref('stg_refunds') }} as r on p.order_id is not distinct from r.order_id
-- SAFE 17: filtered column wrapped in COALESCE.
where coalesce(r.reason, '') <> 'fraud'
