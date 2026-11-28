CREATE DATABASE IF NOT EXISTS tecmibank_lab;
USE tecmibank_lab;

DROP TABLE IF EXISTS comments;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(50) UNIQUE NOT NULL,
  password VARCHAR(100) NOT NULL,         
  full_name VARCHAR(100),
  email VARCHAR(100),
  phone VARCHAR(20),
  rfc VARCHAR(13),
  role VARCHAR(20) DEFAULT 'cliente'
);

CREATE TABLE accounts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  account_number VARCHAR(20) NOT NULL,
  balance DECIMAL(12,2) NOT NULL DEFAULT 0,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE transactions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  account_id INT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  concept VARCHAR(100),
  amount DECIMAL(12,2),
  FOREIGN KEY (account_id) REFERENCES accounts(id)
);

CREATE TABLE comments (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  message TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT INTO users (username, password, full_name, email, phone, rfc, role) VALUES
('ana',   'ana123',   'Ana Torres Ruiz',   'ana@example.com',   '8110000001', 'TORA900101AB1', 'cliente'),
('luis',  'luis123',  'Luis Pérez Gómez',  'luis@example.com',  '8110000002', 'PEGL850505CD2', 'cliente'),
('admin', 'admin123', 'Administrador Lab', 'admin@example.com', '8110000000', 'ADMN800101XX0', 'admin');

INSERT INTO accounts (user_id, account_number, balance) VALUES
(1, '0001-0001', 25000.00),
(1, '0001-0002',  4800.50),
(2, '0002-0001', 98000.00),
(3, '0003-0001',  1000.00);

INSERT INTO transactions (account_id, concept, amount) VALUES
(1, 'Depósito nómina',        15000.00),
(1, 'Pago de tarjeta',        -3200.00),
(1, 'Compra supermercado',     -850.75),
(2, 'Depósito ahorro',         2000.00),
(3, 'Pago crédito automotriz', -9500.00),
(3, 'Depósito cliente',        30000.00),
(4, 'Ajuste administrativo',    1000.00);