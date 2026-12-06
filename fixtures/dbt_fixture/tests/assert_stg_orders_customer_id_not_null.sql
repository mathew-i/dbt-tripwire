-- A singular test on stg_orders.customer_id. Tripwire ignores singular tests, so U01 key_left
-- stays missing. Order 104 has no customer, so it is a warning.
{{ config(severity='warn') }}
select * from {{ ref('stg_orders') }} where customer_id is null
