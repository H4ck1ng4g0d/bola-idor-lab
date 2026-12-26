"""Educational BOLA/IDOR API. Deliberately insecure endpoints: /vulnerable/*.

All tokens, IDs, accounts and product names are fictional fixtures. Never deploy publicly.
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
from contextlib import contextmanager
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

# Intentionally static demo credentials; NOT production authentication.
LAB_TOKENS = {"lab-token-A": "account-a", "lab-token-B": "account-b"}


class QuantityChange(BaseModel):
    quantity: int = Field(ge=1, le=20)


@contextmanager
def connect(path: str) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(path, timeout=5)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def reset_database(path: str) -> None:
    """Seed two independent accounts, baskets and items for repeatable tests."""
    with connect(path) as db:
        db.executescript("""
            DROP TABLE IF EXISTS items;
            DROP TABLE IF EXISTS baskets;
            CREATE TABLE baskets (
                id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL
            );
            CREATE TABLE items (
                id TEXT PRIMARY KEY,
                basket_id TEXT NOT NULL REFERENCES baskets(id),
                product TEXT NOT NULL,
                quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 20)
            );
            INSERT INTO baskets VALUES ('basket-a', 'account-a');
            INSERT INTO baskets VALUES ('basket-b', 'account-b');
            INSERT INTO items VALUES ('item-a1','basket-a','Sample notebook',2);
            INSERT INTO items VALUES ('item-b1','basket-b','Sample backpack',4);
        """)


def authenticate(x_lab_token: Annotated[str | None, Header()] = None) -> str:
    """Authentication only: determine requester identity, not authorization."""
    user = LAB_TOKENS.get(x_lab_token or "")
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing lab token")
    return user


def create_app(db_path: str | None = None) -> FastAPI:
    if db_path is None:
        db_path = str(Path(tempfile.gettempdir()) / f"bola-idor-lab-{os.getpid()}.sqlite3")
    reset_database(db_path)
    app = FastAPI(title="BOLA/IDOR Lab — fictional multi-user baskets", version="1.0")
    app.state.db_path = db_path

    def list_items(basket_id: str, owner: str | None = None) -> dict:
        with connect(db_path) as db:
            if owner is None:
                basket = db.execute("SELECT id,owner_id FROM baskets WHERE id=?", (basket_id,)).fetchone()
            else:
                basket = db.execute("SELECT id,owner_id FROM baskets WHERE id=? AND owner_id=?", (basket_id, owner)).fetchone()
            if not basket:
                raise HTTPException(404, "Basket not found")
            items = db.execute("SELECT id,product,quantity FROM items WHERE basket_id=? ORDER BY id", (basket_id,)).fetchall()
            return {"basket_id": basket["id"], "items": [dict(row) for row in items]}

    @app.get("/health")
    def health():
        return {"status": "ok", "scope": "localhost educational lab only"}

    @app.get("/me")
    def who_am_i(user: Annotated[str, Depends(authenticate)]):
        return {"authenticated_as": user}

    @app.get("/safe/baskets/{basket_id}")
    def safe_read(basket_id: str, user: Annotated[str, Depends(authenticate)]):
        # Object-level authorization on every read.
        return list_items(basket_id, owner=user)

    @app.get("/vulnerable/baskets/{basket_id}")
    def vulnerable_read(basket_id: str, user: Annotated[str, Depends(authenticate)]):
        # BOLA: authenticated request but NO basket ownership check.
        return list_items(basket_id)

    @app.patch("/vulnerable/baskets/{basket_id}/items/{item_id}")
    def vulnerable_update(basket_id: str, item_id: str, payload: QuantityChange,
                          user: Annotated[str, Depends(authenticate)]):
        # Item-to-basket binding is checked; requester-to-basket ownership is NOT.
        with connect(db_path) as db:
            cursor = db.execute("UPDATE items SET quantity=? WHERE id=? AND basket_id=?",
                                (payload.quantity, item_id, basket_id))
            if cursor.rowcount == 0:
                raise HTTPException(404, "Item not found in basket")
        return {"item_id": item_id, "quantity": payload.quantity}

    @app.patch("/safe/baskets/{basket_id}/items/{item_id}")
    def safe_update(basket_id: str, item_id: str, payload: QuantityChange,
                    user: Annotated[str, Depends(authenticate)]):
        # Ownership is enforced IN the database mutation, not via a client owner_id.
        with connect(db_path) as db:
            cursor = db.execute("""
                UPDATE items SET quantity=?
                WHERE id=? AND basket_id=?
                  AND basket_id IN (SELECT id FROM baskets WHERE owner_id=?)
            """, (payload.quantity, item_id, basket_id, user))
            if cursor.rowcount == 0:
                raise HTTPException(404, "Item not found")
        return {"item_id": item_id, "quantity": payload.quantity}

    @app.delete("/vulnerable/baskets/{basket_id}/items/{item_id}")
    def vulnerable_delete(basket_id: str, item_id: str, user: Annotated[str, Depends(authenticate)]):
        with connect(db_path) as db:
            cursor = db.execute("DELETE FROM items WHERE id=? AND basket_id=?", (item_id, basket_id))
            if cursor.rowcount == 0:
                raise HTTPException(404, "Item not found in basket")
        return {"deleted": item_id}

    @app.delete("/safe/baskets/{basket_id}/items/{item_id}")
    def safe_delete(basket_id: str, item_id: str, user: Annotated[str, Depends(authenticate)]):
        with connect(db_path) as db:
            cursor = db.execute("""
                DELETE FROM items
                WHERE id=? AND basket_id=?
                  AND basket_id IN (SELECT id FROM baskets WHERE owner_id=?)
            """, (item_id, basket_id, user))
            if cursor.rowcount == 0:
                raise HTTPException(404, "Item not found")
        return {"deleted": item_id}

    return app


app = create_app()
