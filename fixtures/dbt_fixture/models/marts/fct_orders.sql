-- Mart: N:1 join to customers, window functions.
with orders as (
    select * from {{ ref('int_orders_enriched') }}
),

customers as (
    select * from {{ ref('stg_customers') }}
)

select
    o.order_id,
    o.customer_id,
    c.country_code,
    o.order_date,
    o.status,
    -- UNSAFE 22: both operands are computed upstream and not guarded here.
    o.gross_amount - o.discount as net_amount,
    -- UNSAFE 58: orders without a customer form one partition.
    row_number() over (partition by o.customer_id order by o.order_date) as customer_order_seq,
    -- SAFE 58: partition expression wrapped in COALESCE.
    sum(o.gross_amount_safe) over (partition by coalesce(c.country_code, 'XX')) as country_gross
from orders as o
-- UNSAFE 1: both keys nullable. UNSAFE 2: customers is the "one" side.
inner join customers as c on o.customer_id = c.customer_id
