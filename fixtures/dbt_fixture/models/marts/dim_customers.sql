-- Mart: name building and a window over a computed key.
select
    customer_id,
    customer_key,
    email,
    country_code,
    segment,
    -- UNSAFE 44: || returns NULL when any argument is NULL (DuckDB and Snowflake).
    first_name || ' ' || last_name as full_name,
    -- UNSAFE 44: CONCAT returns NULL on Snowflake; DuckDB skips NULL arguments.
    concat(first_name, ' ', last_name) as full_name_concat,
    -- SAFE 44: every nullable argument wrapped in COALESCE.
    coalesce(first_name, '') || ' ' || coalesce(last_name, '') as full_name_safe,
    -- UNSAFE 58: customer_key is computed upstream.
    row_number() over (partition by customer_key order by valid_from desc) as version_rank
from {{ ref('int_customers_keyed') }}
