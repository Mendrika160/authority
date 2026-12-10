from collections.abc import Sequence
from typing import Any, Generic, TypeVar
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

ModelT = TypeVar("ModelT")


class BaseRepository(Generic[ModelT]):
    model: type[ModelT]

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get(self, id: UUID) -> ModelT | None:
        return await self.session.get(self.model, id)

    async def get_by(self, **kwargs: Any) -> ModelT | None:
        stmt = select(self.model).filter_by(**kwargs).limit(1)
        return (await self.session.execute(stmt)).scalars().first()

    async def get_many(self, ids: Sequence[UUID]) -> list[ModelT]:
        if not ids:
            return []
        stmt = select(self.model).where(self.model.id.in_(set(ids)))
        return list((await self.session.execute(stmt)).scalars().all())

    async def list(self, offset: int = 0, limit: int = 50) -> tuple[list[ModelT], int]:
        total = await self.session.scalar(select(func.count()).select_from(self.model))
        stmt = (
            select(self.model)
            .order_by(self.model.created_at, self.model.id)
            .offset(offset)
            .limit(limit)
        )
        items = list((await self.session.execute(stmt)).scalars().all())
        return items, total or 0

    async def save(self, obj: ModelT) -> ModelT:
        self.session.add(obj)
        await self.session.flush()
        await self.session.refresh(obj)
        return obj

    async def create(self, **data: Any) -> ModelT:
        return await self.save(self.model(**data))

    async def update(self, obj: ModelT, **data: Any) -> ModelT:
        for key, value in data.items():
            setattr(obj, key, value)
        return await self.save(obj)

    async def delete(self, obj: ModelT) -> None:
        await self.session.delete(obj)
        await self.session.flush()
