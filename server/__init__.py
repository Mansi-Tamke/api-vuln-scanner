"""Module 3 — platform layer.

Module 2 produces a report and exits. This package gives that report a life
beyond the run: it is persisted to a database, exposed over an HTTP API,
compared against previous scans, streamed to a dashboard, and rendered as a
report for a human reader.

The scanner package is imported, never re-implemented. Every finding this
layer displays was produced by the same detection code that Module 2's
accuracy figures were measured on, so a number on the dashboard and a number
in the dissertation cannot drift apart.
"""

__version__ = "0.1.0"