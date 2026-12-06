-- Report: customers that never ordered (unsafe form).
select
    customer_id,
    email
from {{ ref('stg_customers') }}
-- UNSAFE 13: one NULL customer_id in stg_orders makes the result empty.
where customer_id not in (select customer_id from {{ ref('stg_orders') }})
