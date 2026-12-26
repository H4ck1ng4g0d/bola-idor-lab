# Authenticated Does Not Mean Authorized: A Reproducible BOLA/IDOR Lab

**Keywords:** Broken Object-Level Authorization (BOLA), IDOR, Multi-Tenant APIs, OWASP API Security, SQL ownership constraints, independent Oracle.

## 1. Executive summary

Object-level authorization failures occur when a backend accepts an identifier for a resource but does not check whether the authenticated requester is allowed to access or change that resource. This local lab models two independent shopping baskets and compares deliberately vulnerable endpoints against ownership-enforced alternatives. No real e-commerce systems or private bounty reports are involved.

## 2. Architecture and trust boundary

The client provides a fictional authentication token (`X-Lab-Token`) and a basket/item identifier. The token maps to an authenticated principal: `account-a` or `account-b`. The database stores `baskets.owner_id`, and each `items.basket_id` references its basket.

The security invariant is:

> Only the authenticated owner of a basket may read, modify or delete its items.

**Authentication** identifies the requester; **authorization** must verify the ownership relationship for *every* operation.

## 3. Falsifiable hypothesis

When logged in as Account A, supplying Basket B's known identifiers to a vulnerable mutation will modify B's persisted data. The same cross-account request to the fixed implementation must not change B's state.

- Actor: A, valid token `lab-token-A`.
- Resource: Basket B, `basket-b`, item `item-b1`.
- Boundary: authenticated user ID must match `baskets.owner_id`.
- Single experiment change: target resource identifiers, while the authenticated identity remains A.
- Independent Oracle: B queries `GET /safe/baskets/basket-b`, before and after the operation.

This lab assumes A already knows the fictional basket and item IDs; it demonstrates authorization failure, not identifier discovery.

## 4. Baseline and proof of concept

Run the server locally (commands in the main README). As Account B, read the legitimate protected basket endpoint:

```http
GET /safe/baskets/basket-b HTTP/1.1
X-Lab-Token: lab-token-B
```

Expected baseline: `item-b1` has quantity **4**.

Now authenticate as A and use B's basket/item identifiers:

```http
PATCH /vulnerable/baskets/basket-b/items/item-b1 HTTP/1.1
X-Lab-Token: lab-token-A
Content-Type: application/json

{"quantity":9}
```

The vulnerable operation returns `200`. The result is only confirmed when B's subsequent independent GET reveals that the quantity persisted as **9**.

For a negative control, restart the lab and send the same request to:

```http
PATCH /safe/baskets/basket-b/items/item-b1 HTTP/1.1
X-Lab-Token: lab-token-A
Content-Type: application/json

{"quantity":9}
```

The safe endpoint returns `404`; the owner B still sees quantity **4**. The protected route uses `404` so an outsider cannot distinguish a nonexistent resource from an inaccessible one.

The test suite also covers unauthorized basket reading and deletion, proper item-to-basket binding, invalid quantity values and authorized modifications by B.

## 5. Technical root cause

The vulnerable mutation validates `item.id` and `item.basket_id`, but *never* relates the basket to the current authenticated principal:

```sql
-- Deliberately vulnerable: no owner predicate
UPDATE items SET quantity = ? WHERE id = ? AND basket_id = ?;
```

This illustrates an important distinction: validating that an item belongs to a basket does not demonstrate that the caller owns the basket.

## 6. Remediation and regression tests

A safer mutation binds the resource to the authenticated identity directly in SQL:

```sql
UPDATE items SET quantity = ?
WHERE id = ? AND basket_id = ?
  AND basket_id IN (SELECT id FROM baskets WHERE owner_id = ?);
```

The final parameter is derived from the trusted authentication context. It is not accepted as a client-controlled `owner_id`.

The lab uses parameterized SQL and validates quantity with a schema. These are useful controls, but neither parameterization nor input validation replaces ownership authorization. The delete mutation uses the same ownership restriction; the read query filters baskets by owner.

Seven automated tests verify the persisted effect through independent protected reads, not just status codes. Run them with:

```bash
python -m unittest discover -s tests -v
```

## 7. Impact and limitations

In a real application, such a flaw could allow unauthorized changes to another customer's basket or unauthorized viewing of its contents. **This project demonstrates that class of issue in a fictional local API only**; it does not establish impact on an actual organization.

The exercise uses static demonstration tokens, seeded predictable IDs and a simple SQLite database. It does not model secure login, privileged roles, payments, distributed transactions or production deployment.

## 8. Lessons learned

1. A valid session is not an authorization decision.
2. Binding `item_id` to `basket_id` is necessary but insufficient when basket ownership is missing.
3. Responses are not the Oracle; verify the persisted state from the legitimate owner's context.
4. Keep ownership checks consistent for reads, updates and deletes.
5. Make the security invariant executable as automated regression tests.

**Portfolio takeaway:** I can reproduce a multi-tenant authorization defect, reason about its trust boundary, validate its real effect with an independent Oracle and implement a backend-level mitigation.
