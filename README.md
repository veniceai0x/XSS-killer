# XSS Killer

A local-only Docker GUI for an intentionally vulnerable XSS training lab and a defensive scanner for isolated development environments.

> **Warning:** the bundled lab is intentionally vulnerable. Run it only on your own machine. The scanner accepts loopback targets only and must not be pointed at systems you do not own or have explicit permission to test.

## Features

- Passive same-origin crawling of HTML pages, forms, hidden inputs, `robots.txt`, and `sitemap.xml`.
- JavaScript bundle discovery, including imports, dynamic imports, and chunk references.
- Endpoint and parameter extraction from page source and JavaScript, including query, path, form, JSON body, and header parameters.
- Active reflected and stored XSS checks using safe canary payloads.
- User-supplied payloads with a required `__CANARY__` placeholder.
- Optional headless Chromium execution checks with all browser network requests blocked.
- Screenshots for browser-confirmed findings, reproduction steps, response evidence, and JSON reports.
- An intentionally vulnerable local lab with reflected, escaped, and stored examples.

## Run with Docker

On Linux:

```bash
docker compose up --build
```

Open:

- GUI: http://127.0.0.1:8080
- Vulnerable lab: http://127.0.0.1:8081

The Compose file uses host networking so the container can reach services on your machine's loopback interface. Reports and screenshots are stored in the `xss-killer-results` Docker volume and are available through the GUI.

Stop the services with:

```bash
docker compose down
```

## Run without Docker

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
playwright install --with-deps chromium
python -m xss_killer
```

## Use the scanner

1. Open the GUI and confirm that the target is a loopback address you are authorized to test.
2. Choose passive discovery, active scanning, or a full scan.
3. Optionally add one custom payload per line. Every active payload must contain `__CANARY__`, which is replaced with a unique value. For browser execution confirmation, the payload should assign the canary to `window.__xss_killer_canary`, as the built-in payloads do.
4. Start the scan and review discovered endpoints, findings, reproduction steps, evidence, and screenshots.

A finding marked **Unescaped reflection confirmed** means the exact payload appeared in an HTML response. A finding marked **Browser execution confirmed** also executed in the isolated headless browser and includes a screenshot.

## Safety design

- The GUI and lab bind to loopback only.
- Targets, discovered URLs, and redirects must stay on the original loopback origin.
- External hosts and non-loopback DNS results are rejected.
- Active scanning requires explicit authorization confirmation.
- Active requests are limited to GET and POST, rate-limited, size-capped, and request-capped.
- Browser validation blocks network access and runs only against local response content.
- The tool does not include WAF/CSP evasion, external attack discovery, credential theft, or cross-role attack features.

## Limitations

- Extraction is heuristic and does not guarantee that every parameter or runtime-generated URL will be found.
- Single-page applications that require user interaction may need additional entry points or manual testing.
- Header parameters are discovered but are not injected by the active scanner.
- Only GET and POST requests are used for active testing.
- Screenshots require the optional Playwright browser validation path; reflection evidence remains available without it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

To include the Chromium execution and screenshot test after installing Playwright and Chromium:

```bash
XSS_KILLER_RUN_BROWSER_TESTS=1 python3 -m unittest discover -s tests -v
```

## Possible additions

- Authenticated crawling using user-provided local session headers.
- Playwright-based crawling for single-page applications that require clicks or navigation.
- CSV and OWASP-style report export.
- Saved scan profiles and payload sets.
