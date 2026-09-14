"""Getting a recorded alert to its destination.

``server.alerts`` decides what is worth saying and writes it down. This sends
it. The split matters because the two fail for unrelated reasons: a decision
fails because the logic is wrong, a delivery fails because someone's endpoint
is down or their URL has a typo. Separated, a broken webhook can be retried
without re-running the decision, and neither needs the other to be tested.

**The network call happens outside any database transaction.** A webhook can
hang for the whole timeout. Holding a PostgreSQL transaction open across that
would hold a pooled connection and its locks hostage to a stranger's server,
and a handful of slow endpoints would exhaust the pool and take the platform
down with them. So each delivery reads what it needs and commits, sends, then
opens a second transaction to record the outcome.

**A failed delivery is not a lost alert.** The row keeps its unresolved
state, so it still suppresses duplicates, and it is picked up again by the
next flush until the attempt limit is reached. After that it is marked failed
and left in the table, visible, rather than retried forever against an
endpoint that is clearly not coming back.

**Limitations, for the report.** This module POSTs to an operator-supplied
URL. A caller who could create alert rules could therefore make the server
issue requests to any address it can reach, including hosts inside a network
the caller cannot reach directly -- server-side request forgery. That is
acceptable here only because the API binds to loopback and the rules are
created by the person running the service. A deployment that widened the bind
address would need both authentication in front of rule creation and an
allow-list of webhook destinations.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from server.alerts import evaluate_scan
from server.db import session_scope
from server.models import AlertDelivery, AlertDeliveryStatus, AlertRule, Scan

logger = logging.getLogger("server.delivery")

#: How long to wait on a webhook before giving up on this attempt.
WEBHOOK_TIMEOUT_SECONDS = 10.0

#: Attempts before a delivery is abandoned. Bounded so a permanently wrong
#: URL does not generate traffic forever; the row stays in the table as the
#: record that the message never got through.
MAX_DELIVERY_ATTEMPTS = 5

#: Deliveries handled per flush. A cap so one pass cannot run unbounded.
DELIVERY_BATCH = 50

#: Identifies this tool in the receiver's logs.
USER_AGENT = "api-vuln-scanner-alerts/1.0"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def send_webhook(url: str, payload: dict) -> tuple[int | None, str | None]:
    """POST one payload. Returns (status_code, error).

    A 4xx or 5xx is a failure even though the request itself succeeded: the
    receiver told us it did not accept the message, and treating that as
    delivered would lose the alert while claiming it was sent.
    """
    try:
        response = httpx.post(
            url,
            json=payload,
            timeout=WEBHOOK_TIMEOUT_SECONDS,
            headers={"User-Agent": USER_AGENT},
        )
    except httpx.HTTPError as exc:
        # Covers timeouts, DNS failures, refused connections and TLS errors.
        # Recorded by class and message so the table says why, not just that.
        return None, f"{type(exc).__name__}: {exc}"

    if response.status_code >= 400:
        return response.status_code, f"webhook returned HTTP {response.status_code}"
    return response.status_code, None


def deliver_one(delivery_id: int) -> bool:
    """Send one recorded alert. Returns True if it got through.

    Three phases on purpose: read and release, send, then record. The middle
    phase holds no database resources at all.
    """
    with session_scope() as session:
        delivery = session.get(AlertDelivery, delivery_id)
        if delivery is None or delivery.status is AlertDeliveryStatus.SENT:
            return False
        rule = session.get(AlertRule, delivery.rule_id)
        if rule is None:
            return False
        url = rule.webhook_url
        payload = delivery.payload or {}
        attempts_so_far = delivery.attempts

    status_code, error = send_webhook(url, payload)

    with session_scope() as session:
        delivery = session.get(AlertDelivery, delivery_id)
        if delivery is None:
            return False
        rule = session.get(AlertRule, delivery.rule_id)

        delivery.attempts = attempts_so_far + 1
        delivery.response_status = status_code
        delivery.error = error

        if error is None:
            delivery.status = AlertDeliveryStatus.SENT
            delivery.delivered_at = _now()
            if rule is not None:
                rule.last_triggered_at = _now()
                rule.consecutive_failures = 0
                rule.last_error = None
            logger.info(
                "alert %s delivered to rule %s (HTTP %s)",
                delivery_id, delivery.rule_id, status_code,
            )
            return True

        if delivery.attempts >= MAX_DELIVERY_ATTEMPTS:
            delivery.status = AlertDeliveryStatus.FAILED
            logger.error(
                "alert %s abandoned after %s attempts: %s",
                delivery_id, delivery.attempts, error,
            )
        else:
            logger.warning(
                "alert %s attempt %s failed: %s",
                delivery_id, delivery.attempts, error,
            )
        if rule is not None:
            rule.consecutive_failures += 1
            rule.last_error = error
        return False


def pending_delivery_ids(limit: int = DELIVERY_BATCH) -> list[int]:
    """Alerts still owed a successful send, oldest first.

    Includes earlier failures below the attempt limit, so a webhook that was
    down during one scan gets its backlog on the next.
    """
    with session_scope() as session:
        return list(
            session.scalars(
                select(AlertDelivery.id)
                .where(
                    AlertDelivery.status != AlertDeliveryStatus.SENT,
                    AlertDelivery.attempts < MAX_DELIVERY_ATTEMPTS,
                )
                .order_by(AlertDelivery.id)
                .limit(limit)
            ).all()
        )


def flush(limit: int = DELIVERY_BATCH) -> tuple[int, int]:
    """Attempt every outstanding delivery. Returns (sent, still_failing)."""
    sent = 0
    failed = 0
    for delivery_id in pending_delivery_ids(limit):
        if deliver_one(delivery_id):
            sent += 1
        else:
            failed += 1
    return sent, failed


def process_scan(scan_id: int) -> dict[str, int]:
    """Evaluate a finished scan for alerts, then try to deliver them.

    The entry point the job registry calls. Returns counts rather than
    raising: alerting is downstream of the scan, and a failure to notify
    must never be able to mark a scan that actually succeeded as failed.
    """
    with session_scope() as session:
        scan = session.get(Scan, scan_id, options=[selectinload(Scan.findings)])
        if scan is None:
            logger.warning("alerting skipped: no scan %s", scan_id)
            return {"raised": 0, "sent": 0, "failed": 0}
        raised = len(evaluate_scan(session, scan))

    sent, failed = flush()
    if raised or sent or failed:
        logger.info(
            "scan %s alerting: %s raised, %s sent, %s failing",
            scan_id, raised, sent, failed,
        )
    return {"raised": raised, "sent": sent, "failed": failed}