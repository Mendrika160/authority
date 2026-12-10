from collections.abc import Iterable

WILDCARD = "*"


def covers(held: Iterable[str], required: str) -> bool:
    resource = required.partition(":")[0]
    return any(granted in (WILDCARD, required, f"{resource}:{WILDCARD}") for granted in held)
