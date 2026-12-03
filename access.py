"""Access-control decision logic (pure functions, easy to test).

Model = Role-based + mandatory classification check + discretionary sharing:
  1. Owner            -> full access to own documents.
  2. Everyone else    -> needs an ACTIVE share (not revoked, not expired) that grants the action.
  3. ALWAYS           -> user clearance must be >= document classification ("no read up").
Admins manage users and read the audit log but get NO automatic access to document contents
(separation of duties).
"""
from datetime import datetime

LEVELS = ["Public", "Internal", "Confidential", "Top Secret"]
PERM_RANK = {"view": 1, "download": 2}
ACTION_NEEDS = {"view": 1, "download": 2}


def share_active(share, now: datetime) -> bool:
    if share is None or share["revoked"]:
        return False
    return not share["expires"] or datetime.fromisoformat(share["expires"]) > now


def decide(user, doc, share, action: str, now: datetime | None = None) -> tuple[bool, str]:
    """Return (allowed, reason). action in {'view','download','share','delete'}."""
    now = now or datetime.now()
    if user["clearance"] < doc["classification"]:
        return False, f"clearance {LEVELS[user['clearance']]} below document level {LEVELS[doc['classification']]}"
    if doc["owner_id"] == user["id"]:
        return True, "owner"
    if action in ("share", "delete"):
        return False, "only the owner can " + action
    if not share_active(share, now):
        return False, "no active share"
    if PERM_RANK[share["permission"]] < ACTION_NEEDS[action]:
        return False, f"share grants only '{share['permission']}'"
    return True, f"shared ({share['permission']})"
