from typing import Annotated, ClassVar, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

T = TypeVar("T")

LoginPassword = Annotated[str, Field(max_length=128)]
Password = Annotated[LoginPassword, Field(min_length=8)]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class UpdateModel(BaseModel):
    nullable: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="after")
    def reject_explicit_nulls(self):
        blank = sorted(
            name for name in self.model_fields_set - self.nullable if getattr(self, name) is None
        )
        if blank:
            raise ValueError(f"{', '.join(blank)} cannot be null")
        return self


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    offset: int
    limit: int


class Message(BaseModel):
    detail: str
