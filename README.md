# XSS Killer

A local-only Docker GUI for an intentionally vulnerable XSS training lab and a defensive scanner for isolated development environments.

> **Warning:** the bundled lab is intentionally vulnerable. Run it only on your own machine. The scanner is designed to accept loopback targets only and must not be pointed at systems you do not own or have explicit permission to test.

## Run locally

```bash
docker compose up --build
```

On Linux, open:

- GUI: http://127.0.0.1:8080
- Vulnerable lab: http://127.0.0.1:8081

The Compose file uses host networking so the container can reach services on your machine's loopback interface. Scan results and screenshots are stored in `./results`.

## Safety design

- The GUI binds to loopback only.
- Scan targets and redirects are restricted to the same loopback origin.
- Active scanning requires explicit authorization confirmation.
- Requests are rate-limited and capped; destructive HTTP methods are not used.
- Browser validation blocks network access and captures screenshots only for confirmed local findings.

## Development

```bash
python3 -m unittest discover -s tests -v
```
