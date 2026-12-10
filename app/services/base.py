from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any, ClassVar, Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError

from app.core.errors import ConflictError, NotFoundError
from app.repositories.base import BaseRepository
from app.services.policy import Actor

ModelT = TypeVar("ModelT")
CreateT = TypeVar("CreateT", bound=BaseModel)
UpdateT = TypeVar("UpdateT", bound=BaseModel)

Relations = dict[str, tuple[type[BaseRepository], str]]


class BaseService(Generic[ModelT, CreateT, UpdateT]):
    label = "resource"
    relations: ClassVar[Relations] = {}

    def __init__(self, repo: BaseRepository[ModelT]) -> None:
        self.repo = repo
        self.related = {
            attr: (repo_cls(repo.session), label)
            for attr, (repo_cls, label) in self.relations.items()
        }

    def create_values(self, data: CreateT) -> dict[str, Any]:
        return data.model_dump()

    def update_values(self, data: UpdateT) -> dict[str, Any]:
        return data.model_dump(exclude_unset=True)

    async def authorize_write(
        self, actor: Actor, obj: ModelT | None, data: CreateT | UpdateT | None
    ) -> None:
        return None

    async def authorize_related(
        self, actor: Actor, obj: ModelT, attr: str, granted: Sequence[Any]
    ) -> None:
        return None

    @contextmanager
    def unique_guard(self) -> Iterator[None]:
        try:
            yield
        except IntegrityError as exc:
            if "unique" not in str(exc.orig).lower():
                raise
            raise ConflictError(f"{self.label} already exists") from exc

    async def find(self, repo: BaseRepository, id: UUID, label: str | None = None) -> Any:
        obj = await repo.get(id)
        if obj is None:
            raise NotFoundError(f"{label or self.label} not found")
        return obj

    async def get(self, id: UUID) -> ModelT:
        return await self.find(self.repo, id)

    async def list(self, offset: int = 0, limit: int = 50) -> tuple[list[ModelT], int]:
        return await self.repo.list(offset, limit)

    async def create(self, data: CreateT, actor: Actor) -> ModelT:
        await self.authorize_write(actor, None, data)
        with self.unique_guard():
            return await self.repo.create(**self.create_values(data))

    async def update(self, id: UUID, data: UpdateT, actor: Actor) -> ModelT:
        obj = await self.get(id)
        await self.authorize_write(actor, obj, data)
        with self.unique_guard():
            return await self.repo.update(obj, **self.update_values(data))

    async def delete(self, id: UUID, actor: Actor) -> None:
        obj = await self.get(id)
        await self.authorize_write(actor, obj, None)
        await self.repo.delete(obj)

    async def _load_pair(
        self, id: UUID, attr: str, related_ids: Sequence[UUID]
    ) -> tuple[ModelT, Sequence[Any]]:
        repo, label = self.related[attr]
        obj = await self.get(id)
        unique = list(dict.fromkeys(related_ids))
        items = await repo.get_many(unique)
        if len(items) != len(unique):
            raise NotFoundError(f"{label} not found")
        return obj, items

    async def _change_related(
        self,
        id: UUID,
        attr: str,
        related_ids: Sequence[UUID],
        actor: Actor,
        change: Callable[[Sequence[Any], Sequence[Any]], Sequence[Any]],
        grants: bool,
    ) -> ModelT:
        obj, items = await self._load_pair(id, attr, related_ids)
        await self.authorize_related(actor, obj, attr, items if grants else [])
        setattr(obj, attr, change(list(getattr(obj, attr)), items))
        return await self.repo.save(obj)

    async def set_related(
        self, id: UUID, attr: str, related_ids: Sequence[UUID], actor: Actor
    ) -> ModelT:
        return await self._change_related(
            id, attr, related_ids, actor, lambda current, items: items, True
        )

    async def add_related(self, id: UUID, attr: str, related_id: UUID, actor: Actor) -> ModelT:
        return await self._change_related(
            id,
            attr,
            [related_id],
            actor,
            lambda current, items: current + [i for i in items if i not in current],
            True,
        )

    async def remove_related(self, id: UUID, attr: str, related_id: UUID, actor: Actor) -> ModelT:
        return await self._change_related(
            id,
            attr,
            [related_id],
            actor,
            lambda current, items: [i for i in current if i not in items],
            False,
        )
