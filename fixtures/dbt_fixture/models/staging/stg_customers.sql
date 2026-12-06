-- Staging: pass-through, one rename, UPPER (NULL-preserving).
select
    customer_id,
    first_name,
    last_name,
    email,
    upper(country) as country_code,
    segment,
    national_id,
    valid_from
from {{ source('shop', 'customers') }}
