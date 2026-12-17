CREATE TABLE accounts (
    account_id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    routing_key VARCHAR(64) NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
