-- Mart: shipments -> labels on tracking_number. shipments has a (warn) unique test on
-- tracking_number, but the data profile finds 3 duplicated keys of 198 (1.52%): "many".
select
    s.shipment_id,
    s.tracking_number,
    l.label_id,
    l.printed_at
from {{ source('shop', 'shipments') }} as s
-- UNSAFE 1: both keys nullable. UNSAFE 2: labels is the "one" side; shipments is not,
-- despite its unique test (contradicted by the data).
left join {{ source('shop', 'shipment_labels') }} as l on s.tracking_number = l.tracking_number
