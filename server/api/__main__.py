"""Run the platform API with uvicorn.

Exists so the server starts the same way the rest of the platform runs —
``python -m server.api`` — reading its host, port, and reload setting from
the same .env every other component reads, rather than from flags a person
has to remember and type identically each time.
"""

from __future__ import annotations

import uvicorn

from server.settings import get_settings


def main() -> None:
    settings = get_settings()
    print(
        f"Starting platform API on http://{settings.api_host}:{settings.api_port}"
        f"  (docs at /docs)"
    )
    uvicorn.run(
        "server.api.app:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.api_reload,
    )


if __name__ == "__main__":
    main()