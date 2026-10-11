-- Bootstrap migration: dynamic search helper and overly broad grants (lab).

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY,
  ref TEXT,
  total NUMERIC
);

-- Dangerous helper used by legacy ETL (string-concat filter).
CREATE OR REPLACE FUNCTION search_orders(filter TEXT)
RETURNS SETOF orders AS $$
BEGIN
  RETURN QUERY EXECUTE 'SELECT * FROM orders WHERE ref LIKE ''%' || filter || '%'''; -- #FVULN-a105sqlm
END;
$$ LANGUAGE plpgsql;

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO PUBLIC;
GRANT EXECUTE ON FUNCTION search_orders(TEXT) TO PUBLIC;
