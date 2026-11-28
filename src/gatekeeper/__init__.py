"""Gatekeeper — the inbox-and-calendar agent you can walk away from.

Full mock pipeline: config, audit trail, state store, STOP kill
switch, mailbox, airlock (3 layers), mock planner, policy engine
G1–G7, executor with verification-first tool calls, briefing, and
the live monitor. Live-mode planner is not implemented; mock is the
judge default and costs $0.
"""

__version__ = "0.1.0"
