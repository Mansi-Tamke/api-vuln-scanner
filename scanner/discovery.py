"""Attack-surface discovery for the scanner engine.

Fetches the target's OpenAPI document through the evidence-recording HTTP
client and hands it to the parser. Retrieval is logged like any other
exchange, so the inventory a scan was based on can be reconstructed later.
"""

from __future__ import annotations

from scanner.config import ScannerConfig
from scanner.http_client import HttpClient
from scanner.spec import Inventory, SpecError, parse_spec


class DiscoveryError(Exception):
    """Raised when the specification cannot be retrieved."""


def fetch_inventory(config: ScannerConfig, client: HttpClient) -> Inventory:
    """Retrieve and parse the target's OpenAPI specification.

    Args:
        config: The loaded scanner configuration.
        client: An evidence-recording HTTP client.

    Returns:
        The parsed Inventory of operations.

    Raises:
        DiscoveryError: if the document cannot be fetched or parsed.
    """
    result = client.get(
        config.target.openapi_url,
        label="discovery:openapi",
        identity=None,
    )

    if not result.reached_target:
        raise DiscoveryError(f"could not reach {config.target.openapi_url}: {result.error}")

    if result.status_code != 200:
        raise DiscoveryError(
            f"{config.target.openapi_url} returned HTTP {result.status_code}"
        )

    document = result.json()
    if document is None:
        raise DiscoveryError(f"{config.target.openapi_url} did not return valid JSON")

    try:
        return parse_spec(document)
    except SpecError as exc:
        raise DiscoveryError(f"could not parse specification: {exc}") from exc