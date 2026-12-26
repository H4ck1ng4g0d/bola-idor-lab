# Start here — Kali Linux

1. Create a fresh Python virtual environment:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install -r requirements.txt
   ```

2. Run the seven tests:

   ```bash
   python -m unittest discover -s tests -v
   ```

3. Start the API:

   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8001
   ```

4. In a separate terminal, use the commands in [HTTP exercises](docs/HTTP-EXERCISES.md). Local Swagger UI: <http://127.0.0.1:8001/docs>.

5. Review [English](docs/WRITEUP-EN.md) and [Spanish](docs/WRITEUP-ES.md) articles, then commit to a *new* public repository `bola-idor-lab` (separate from race-condition-lab).

**Privacy:** Original toy fixtures only; no bounty target domains, production cookies, user IDs, addresses, tokens or report numbers.
**Safety:** The vulnerable endpoints are for an isolated localhost learning lab, not hosting on public infrastructure.
