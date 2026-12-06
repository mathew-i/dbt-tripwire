-- Report: customers that never ordered (safe forms).
select
    c.customer_id,
    c.email
from {{ ref('stg_customers') }} as c
where
    -- SAFE 13: NOT EXISTS is not affected by NULLs.
    not exists (
        select 1
        from {{ ref('stg_orders') }} as o
        where o.customer_id = c.customer_id
    )
    -- SAFE 13: the subquery filters NULLs out.
    and c.customer_id not in (
        select customer_id
        from {{ ref('stg_orders') }}
        where customer_id is not null
    )
