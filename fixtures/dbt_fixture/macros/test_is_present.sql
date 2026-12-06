-- A custom generic not-null test, for the Phase 6 check that tripwire.yml can add test names.
{% test is_present(model, column_name) %}
select * from {{ model }} where {{ column_name }} is null
{% endtest %}
