# Estar autenticado no significa estar autorizado: laboratorio BOLA/IDOR

**Temas:** Broken Object-Level Authorization, IDOR, APIs multiusuario, validación de ownership, Oracle independiente.

## 1. Resumen ejecutivo

Un fallo de autorización a nivel de objeto aparece cuando un backend acepta un identificador de recurso sin comprobar si el usuario autenticado está autorizado para acceder a él o modificarlo. Este laboratorio local utiliza dos carritos independientes y compara endpoints deliberadamente vulnerables con versiones protegidas. No reutiliza información de programas Bug Bounty ni representa sistemas reales.

## 2. Arquitectura y frontera de seguridad

El cliente envía un token ficticio (`X-Lab-Token`) y los identificadores de carrito y producto. El token identifica a `account-a` o `account-b`. La base de datos mantiene `baskets.owner_id`, mientras que `items.basket_id` vincula cada línea de producto con su carrito.

La invariante es:

> Solo el propietario autenticado de un carrito puede consultar, modificar o eliminar sus productos.

**Autenticación** identifica al actor. **Autorización** comprueba que ese actor tiene permiso sobre *ese objeto concreto*.

## 3. Hipótesis falsable — Hunter's Loop 11.0

Si la cuenta A envía los identificadores válidos del carrito B a la operación vulnerable, el estado persistido del carrito B cambiará. La misma solicitud a la implementación segura no modificará el estado.

- Actor: A, token válido `lab-token-A`.
- Recurso: carrito `basket-b`, línea `item-b1`.
- Frontera: el actor autenticado debe corresponder al `owner_id` del carrito.
- Variable de la prueba: identificadores del recurso objetivo; la identidad sigue siendo A.
- Oracle independiente: consultar `GET /safe/baskets/basket-b` como B antes y después.

La prueba parte de identificadores conocidos y ficticios. Evalúa la autorización, no la facilidad de descubrir identificadores.

## 4. Baseline, prueba y Oracle

Con el servidor ejecutándose únicamente en localhost, la cuenta B consulta su propio carrito:

```http
GET /safe/baskets/basket-b HTTP/1.1
X-Lab-Token: lab-token-B
```

Baseline: la cantidad de `item-b1` es **4**.

La cuenta A intenta modificar un recurso de B:

```http
PATCH /vulnerable/baskets/basket-b/items/item-b1 HTTP/1.1
X-Lab-Token: lab-token-A
Content-Type: application/json

{"quantity":9}
```

La operación vulnerable devuelve `200`. El **CONFIRMED** no depende de ese código, sino de que B consulta de nuevo su propio carrito y observa la cantidad **9 persistida**.

Tras reiniciar el laboratorio para restablecer los datos, se repite la operación contra el endpoint seguro:

```http
PATCH /safe/baskets/basket-b/items/item-b1 HTTP/1.1
X-Lab-Token: lab-token-A
Content-Type: application/json

{"quantity":9}
```

La respuesta es `404` y el Oracle de B permanece en **4**. Este resultado es **PASSED**: no se vulneró la invariante. El `404` evita dar pistas sobre si el recurso existe pero pertenece a otra cuenta.

Los tests también cubren lectura cruzada, eliminación no autorizada, pertenencia del ítem al carrito, validación de cantidades y operaciones legítimas del propietario.

## 5. Causa raíz

La versión vulnerable valida que el producto pertenece al carrito, pero no comprueba si el carrito pertenece al usuario autenticado:

```sql
-- Vulnerable a BOLA: falta la relación con el usuario
UPDATE items SET quantity = ? WHERE id = ? AND basket_id = ?;
```

**Verificar `item_id → basket_id` no equivale a verificar `usuario autenticado → basket_id`.** Son fronteras distintas.

## 6. Mitigación y regresión

En la implementación corregida, la condición SQL incluye al propietario obtenido del contexto de autenticación:

```sql
UPDATE items SET quantity = ?
WHERE id = ? AND basket_id = ?
  AND basket_id IN (SELECT id FROM baskets WHERE owner_id = ?);
```

La identidad no viene de un `user_id` controlado por el cliente. La consulta de lectura filtra por propietario y la eliminación incorpora la misma restricción. Los parámetros SQL evitan inyección; la validación del DTO limita cantidades, pero ninguna de esas medidas sustituye la autorización de objeto.

El laboratorio cuenta con **7 tests de regresión** que verifican el estado mediante consultas autorizadas independientes:

```bash
python -m unittest discover -s tests -v
```

## 7. Impacto y límites

En una aplicación real, un fallo de este tipo podría permitir consultar o modificar el carrito de otro usuario. **Este repositorio solo demuestra la clase de vulnerabilidad mediante una API local ficticia**: no acredita explotación de ninguna organización.

Usamos tokens estáticos de laboratorio, identificadores predecibles, dos actores y SQLite. No es un sistema de login real ni una plataforma de pagos; debe permanecer limitado a localhost.

## 8. Lecciones aprendidas

1. Tener una sesión válida no autoriza a operar sobre cualquier recurso.
2. La vinculación ítem-carrito es necesaria, pero sin ownership sigue existiendo BOLA.
3. HTTP 200 no es el Oracle: importa el estado persistido observado por el propietario legítimo.
4. Las comprobaciones de ownership deben cubrir lectura, actualización y eliminación.
5. Una invariante de seguridad debería traducirse en tests automatizados.

**Valor para el portafolio:** demuestra análisis de fronteras de confianza, pruebas A/B, verificación independiente y remediación en backend.
