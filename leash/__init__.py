"""Leash: a deterministic policy gateway for MCP agents.

Every customer record carries its consent. Leash makes sure no agent breaks it.
"""
from .labels import Label
from .engine import LeashEngine, Session, Decision, blocked_text
from .consent import ConsentClient, ConsentUnavailable
from .audit import AuditLog, verify as verify_audit, export as export_audit

__version__ = "0.1.0"
__all__ = ["LeashEngine", "Session", "Decision", "Label", "ConsentClient", "ConsentUnavailable",
           "AuditLog", "verify_audit", "export_audit", "blocked_text"]
