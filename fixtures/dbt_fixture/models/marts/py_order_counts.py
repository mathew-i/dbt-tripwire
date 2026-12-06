# Python model: tripwire cannot parse it and must list it as not analyzable.
def model(dbt, session):
    dbt.config(materialized="table")
    orders = dbt.ref("stg_orders")
    return orders.aggregate("customer_id, count(*) as order_count", "customer_id")
