-- Intermediate: computed surrogate key, COALESCE.
select
    customer_id,
    -- SAFE 44: every nullable argument of || is wrapped in COALESCE.
    md5(
        coalesce(national_id, '') || '|' || coalesce(cast(valid_from as varchar), '')
    ) as customer_key,
    first_name,
    last_name,
    email,
    country_code,
    coalesce(segment, 'unknown') as segment,
    valid_from
from {{ ref('stg_customers') }}
