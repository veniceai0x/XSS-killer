from __future__ import annotations

import os
from pathlib import Path

from .app import make_app_server
from .lab import start_lab


def main() -> None:
    root_dir = Path(os.environ.get("XSS_KILLER_DATA_DIR", "results")).resolve()
    lab_enabled = os.environ.get("XSS_KILLER_LAB_ENABLED", "1") == "1"
    lab_server = None
    if lab_enabled:
        try:
            lab_port = int(os.environ.get("XSS_KILLER_LAB_PORT", "8081"))
            lab_server, _ = start_lab(port=lab_port)
            print(f"Vulnerable lab: http://127.0.0.1:{lab_server.server_port}", flush=True)
        except OSError as exc:
            print(f"Lab could not start: {exc}", flush=True)
    try:
        app = make_app_server(port=int(os.environ.get("XSS_KILLER_PORT", "8080")), root_dir=root_dir)
    except OSError as exc:
        if lab_server is not None:
            lab_server.shutdown()
        raise exc
    print(f"GUI: http://127.0.0.1:{app.server_port}", flush=True)
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.server_close()
        if lab_server is not None:
            lab_server.shutdown()
            lab_server.server_close()


if __name__ == "__main__":
    main()
