-- Mart: N:1 join events -> shipments. No uniqueness test on shipment_id; the data profile
-- finds 1 duplicated key of 200 (0.5%), under the 1% threshold, so shipments is "one".
select
    e.event_id,
    e.event_type,
    e.event_at,
    s.shipment_id,
    s.carrier
from {{ source('shop', 'shipment_events') }} as e
-- UNSAFE 1: both keys nullable. UNSAFE 2: shipments is the "one" side (profile).
inner join {{ source('shop', 'shipments') }} as s on e.shipment_id = s.shipment_id
