# BOLA/IDOR Lab — Object-Level Authorization in a Multi-User API

[English writeup](docs/WRITEUP-EN.md) · [Artículo en español](docs/WRITEUP-ES.md) · [HTTP exercises](docs/HTTP-EXERCISES.md)

> **Safety and scope:** Original fictional training application. Intentionally vulnerable routes exist **only for local education**. Do not deploy it publicly. This project is not based on or a disclosure of any private bug bounty report.

## What the lab demonstrates

A caller can be **authenticated** and still lack **authorization** to manipulate another account's objects. The API has two fictional users (`account-a` / `account-b`), separate baskets and items, and three comparison pairs:

| Operation | Deliberately vulnerable | Ownership-enforced |
| --- | --- | --- |
| Read a basket | `GET /vulnerable/baskets/{basket_id}` | `GET /safe/baskets/{basket_id}` |
| Update a quantity | `PATCH /vulnerable/baskets/{basket_id}/items/{item_id}` | `PATCH /safe/baskets/{basket_id}/items/{item_id}` |
| Delete an item | `DELETE /vulnerable/baskets/{basket_id}/items/{item_id}` | `DELETE /safe/baskets/{basket_id}/items/{item_id}` |

**Security boundary:** `authenticated principal → basket.owner_id → item.basket_id`.

**Independent Oracle:** Account B queries `GET /safe/baskets/basket-b` before and after the cross-account attempt. A successful response alone does *not* prove unauthorized modification.

```mermaid
flowchart TD
  A[Account A authenticated] --> I[Basket B identifier supplied]
  I --> V{Server validates basket ownership?}
  V -->|No — vulnerable route| M[Read or modify Basket B]
  V -->|Yes — safe route| D[Reject unauthorized request]
  M --> O[Account B independently verifies state]
  D --> O
```

## Run locally (Kali Linux / macOS / Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Open <http://127.0.0.1:8001/docs> for local interactive API documentation.

Demo credentials are intentionally *not* real secrets:

- Account A: `X-Lab-Token: lab-token-A`
- Account B: `X-Lab-Token: lab-token-B`
- B's basket/item: `basket-b` / `item-b1`
- Initial B quantity: `4`

## Quick proof of concept — local fixture only

In another terminal:

```bash
# Baseline: B checks B's own basket (quantity = 4)
curl -s -H 'X-Lab-Token: lab-token-B' http://127.0.0.1:8001/safe/baskets/basket-b

# Cross-account operation: authenticated as A, referencing basket B
curl -i -X PATCH http://127.0.0.1:8001/vulnerable/baskets/basket-b/items/item-b1 \
  -H 'X-Lab-Token: lab-token-A' -H 'Content-Type: application/json' \
  -d '{"quantity":9}'

# Oracle: B observes persisted unauthorized change (quantity = 9)
curl -s -H 'X-Lab-Token: lab-token-B' http://127.0.0.1:8001/safe/baskets/basket-b
```

Restart Uvicorn to reset the fictional database to its initial fixture, then retry with the **safe** PATCH endpoint. Account A is rejected (`404`) and Account B's quantity remains `4`.

See [HTTP exercises](docs/HTTP-EXERCISES.md) for all operations and an explanation of reset behavior.

## Automated regression tests

```bash
python -m unittest discover -s tests -v
```

Seven tests verify authenticated access, cross-account reads, persistent unauthorized writes/deletes, safe negative controls, basket-item binding, input validation, and authorized operations. The tests use isolated temporary SQLite databases and never touch live targets.

## Root cause and remediation

The vulnerable queries bind an item to a basket but do not bind the basket to the **authenticated principal**. In the safe mutations, the SQL condition enforces ownership in the same mutation:

```sql
UPDATE items SET quantity = ?
WHERE id = ? AND basket_id = ?
  AND basket_id IN (SELECT id FROM baskets WHERE owner_id = ?);
```

The `owner_id` comes from trusted authentication context, **not from JSON supplied by the caller**. For unauthorized requests the lab returns `404` to avoid distinguishing absent from inaccessible resources.

## Limitations

- This is a deliberately simplified training API; static tokens are fixtures, not secure authentication.
- It does not model payments, customer PII, production authorization middleware, or identity federation.
- A single-user local server is sufficient; no external host is required.
- The vulnerable/safe tests are deterministic. No claims are made about a real organization or program.

## Portfolio focus

**API Security · Broken Object-Level Authorization (BOLA) · IDOR · SQL Ownership Validation · FastAPI · SQLite · Regression Testing · Independent Oracles**
