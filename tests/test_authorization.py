"""Oracle-based, cross-account BOLA regression tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from app.main import create_app

A = {"X-Lab-Token": "lab-token-A"}
B = {"X-Lab-Token": "lab-token-B"}


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.client = TestClient(create_app(str(Path(self.temp.name) / "fixture.db")))

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def oracle(self, basket="basket-b"):
        # Independent check from the rightful account's protected GET.
        response = self.client.get(f"/safe/baskets/{basket}", headers=B if basket == "basket-b" else A)
        self.assertEqual(response.status_code, 200)
        return response.json()["items"]

    def test_authentication_is_not_authorization(self):
        self.assertEqual(self.client.get("/me", headers=A).json()["authenticated_as"], "account-a")
        self.assertEqual(self.client.get("/me").status_code, 401)
        self.assertEqual(self.client.get("/safe/baskets/basket-b", headers=A).status_code, 404)
        self.assertEqual(self.client.get("/vulnerable/baskets/basket-b", headers=A).status_code, 200)

    def test_vulnerable_cross_account_update_changes_persisted_state(self):
        self.assertEqual(self.oracle()[0]["quantity"], 4)
        response = self.client.patch("/vulnerable/baskets/basket-b/items/item-b1", headers=A,
                                     json={"quantity": 9})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.oracle()[0]["quantity"], 9)  # Actual effect, not HTTP code.

    def test_secure_cross_account_update_does_not_change_state(self):
        baseline = self.oracle()
        response = self.client.patch("/safe/baskets/basket-b/items/item-b1", headers=A,
                                     json={"quantity": 9})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.oracle(), baseline)

    def test_vulnerable_cross_account_delete_changes_persisted_state(self):
        self.assertEqual(len(self.oracle()), 1)
        response = self.client.delete("/vulnerable/baskets/basket-b/items/item-b1", headers=A)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.oracle(), [])

    def test_secure_cross_account_delete_does_not_change_state(self):
        baseline = self.oracle()
        response = self.client.delete("/safe/baskets/basket-b/items/item-b1", headers=A)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.oracle(), baseline)

    def test_item_basket_binding_and_quantity_validation(self):
        wrong_basket = self.client.patch("/vulnerable/baskets/basket-a/items/item-b1",
                                         headers=A, json={"quantity": 9})
        self.assertEqual(wrong_basket.status_code, 404)
        invalid = self.client.patch("/vulnerable/baskets/basket-b/items/item-b1",
                                    headers=A, json={"quantity": -1})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.oracle()[0]["quantity"], 4)

    def test_authorized_owner_can_modify_and_delete(self):
        update = self.client.patch("/safe/baskets/basket-b/items/item-b1", headers=B,
                                   json={"quantity": 6})
        self.assertEqual(update.status_code, 200)
        self.assertEqual(self.oracle()[0]["quantity"], 6)
        delete = self.client.delete("/safe/baskets/basket-b/items/item-b1", headers=B)
        self.assertEqual(delete.status_code, 200)
        self.assertEqual(self.oracle(), [])


if __name__ == "__main__":
    unittest.main()
