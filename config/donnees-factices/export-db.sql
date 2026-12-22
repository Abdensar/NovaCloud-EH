-- Export de base de donnees factice pour le laboratoire NovaCloud.
-- Aucune donnee reelle : les clients et adresses sont inventes.
CREATE TABLE customers (
  id INTEGER PRIMARY KEY,
  full_name TEXT,
  email TEXT,
  plan TEXT
);
INSERT INTO customers VALUES
  (1, 'Fake Customer One', 'one@example.invalid', 'pro'),
  (2, 'Fake Customer Two', 'two@example.invalid', 'basic'),
  (3, 'Fake Customer Three', 'three@example.invalid', 'enterprise');
