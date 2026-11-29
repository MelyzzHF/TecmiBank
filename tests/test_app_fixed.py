import os
import re
import unittest
from decimal import Decimal
from unittest.mock import MagicMock, patch

os.environ.setdefault("FLASK_SECRET_KEY", "unit-test-secret-key-that-is-at-least-32-chars")
os.environ.setdefault("SESSION_COOKIE_SECURE", "false")
os.environ.setdefault("DB_HOST", "127.0.0.1")
os.environ.setdefault("DB_PORT", "3307")
os.environ.setdefault("DB_NAME", "tecmibank_secure")
os.environ.setdefault("DB_USER", "unit_test")
os.environ.setdefault("DB_PASSWORD", "unit_test_password")

import app_fixed
from werkzeug.security import check_password_hash, generate_password_hash


class FixedAppTests(unittest.TestCase):
    def setUp(self):
        app_fixed.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        self.client = app_fixed.app.test_client()

    def csrf_token(self):
        response = self.client.get("/login")
        match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def login_session(self, user_id=1):
        with self.client.session_transaction() as user_session:
            user_session["user_id"] = user_id
            user_session["_csrf_token"] = "test-csrf-token"

    def test_post_without_csrf_token_is_rejected(self):
        with patch.object(app_fixed, "run") as run:
            response = self.client.post("/login", data={"username": "ana", "password": "x"})
        self.assertEqual(response.status_code, 400)
        run.assert_not_called()

    def test_login_treats_injection_text_as_a_literal_username(self):
        with patch.object(app_fixed, "run", return_value=None) as run:
            response = self.client.post(
                "/login",
                data={
                    "csrf_token": self.csrf_token(),
                    "username": "ana' OR '1'='1",
                    "password": "irrelevant",
                },
            )
        self.assertEqual(response.status_code, 200)  # invalid credentials stay on login
        self.assertIn("%s", run.call_args.args[0])
        self.assertEqual(run.call_args.args[2], ("ana' OR '1'='1",))

    def test_login_accepts_a_valid_password_hash(self):
        password = "password-for-test"
        with patch.object(
            app_fixed,
            "run",
            return_value={
                "id": 7,
                "username": "ana",
                "password": generate_password_hash(password),
                "role": "cliente",
            },
        ) as run:
            response = self.client.post(
                "/login",
                data={
                    "csrf_token": self.csrf_token(),
                    "username": "ana",
                    "password": password,
                },
            )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(check_password_hash(run.return_value["password"], password))

    def test_other_users_account_is_not_accessible(self):
        self.login_session()
        with patch.object(app_fixed, "run", return_value=None) as run:
            response = self.client.get("/account/99")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(run.call_args.args[2], (99, 1))

    def test_search_input_is_parameterized_and_html_escaped(self):
        self.login_session()
        search_rows = []
        total = {"total": Decimal("0.00")}
        with patch.object(app_fixed, "run", side_effect=[search_rows, total]) as run:
            response = self.client.get("/search?q=%3Cb%3ELAB%3C%2Fb%3E")
        self.assertEqual(response.status_code, 200)
        sql, _, params = run.call_args_list[0].args
        self.assertNotIn("<b>LAB</b>", sql)
        self.assertIn("%<b>LAB</b>%", params)
        self.assertIn("&lt;b&gt;LAB&lt;/b&gt;", response.get_data(as_text=True))

    def test_transfer_rejects_negative_amount_before_database_transaction(self):
        self.login_session()
        with patch.object(app_fixed, "db_transaction") as transaction, patch.object(
            app_fixed, "run", return_value=[]
        ):
            response = self.client.post(
                "/transfer",
                data={
                    "csrf_token": "test-csrf-token",
                    "from_account": "1",
                    "to_account": "0002-0001",
                    "amount": "-1.00",
                    "concept": "test",
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn("monto positivo", response.get_data(as_text=True))
        transaction.assert_not_called()

    def test_transfer_commits_both_balances_and_ledger_rows(self):
        self.login_session()
        connection = MagicMock()
        cursor = MagicMock()
        connection.cursor.return_value.__enter__.return_value = cursor
        cursor.fetchall.side_effect = [
            [{"id": 2}],
            [
                {"id": 1, "user_id": 1, "balance": Decimal("100.00")},
                {"id": 2, "user_id": 2, "balance": Decimal("50.00")},
            ],
        ]
        with patch.object(app_fixed.pymysql, "connect", return_value=connection), patch.object(
            app_fixed, "run", return_value=[]
        ):
            response = self.client.post(
                "/transfer",
                data={
                    "csrf_token": "test-csrf-token",
                    "from_account": "1",
                    "to_account": "0002-0001",
                    "amount": "10.25",
                    "concept": "Pago de prueba",
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Transferencia realizada", response.get_data(as_text=True))
        connection.commit.assert_called_once()
        connection.rollback.assert_not_called()
        sql_statements = [call.args[0] for call in cursor.execute.call_args_list]
        self.assertEqual(sum(statement.startswith("UPDATE accounts") for statement in sql_statements), 2)
        self.assertEqual(sum(statement.startswith("INSERT INTO transactions") for statement in sql_statements), 2)


if __name__ == "__main__":
    unittest.main()
