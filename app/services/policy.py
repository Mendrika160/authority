from collections.abc import Iterable, Sequence
from typing import Protocol
from uuid import UUID

from app.core.errors import ForbiddenError
from app.core.permissions import WILDCARD, covers

PRIVILEGED_ROLE = "admin"


class Actor(Protocol):
    user_id: UUID
    perms: Sequence[str]


def is_superuser(perms: Iterable[str]) -> bool:
    return WILDCARD in perms


def require_covered(actor: Actor, required: Iterable[str], detail: str) -> None:
    if not all(covers(actor.perms, name) for name in required):
        raise ForbiddenError(detail)


def require_superuser(actor: Actor, detail: str) -> None:
    require_covered(actor, [WILDCARD], detail)


def role_requirements(role) -> set[str]:
    needed = {permission.name for permission in role.permissions}
    if role.name == PRIVILEGED_ROLE:
        needed.add(WILDCARD)
    return needed


def forbid_self(actor: Actor, target_id: UUID, detail: str) -> None:
    if actor.user_id == target_id:
        raise ForbiddenError(detail)
