"""
Core data model for the vulnerable API testbed.

Defines the two things every authorization check depends on:
  * WHO is calling  -> User.role      (basis of BFLA test cases)
  * WHO owns a thing -> Document.owner_id (basis of BOLA test cases)

Every vulnerable and secure endpoint in Module 1 is a variation on
checking, or failing to check, one of those two fields.
"""

from enum import Enum

from pydantic import BaseModel, Field


class Role(str, Enum):
    """Privilege levels recognised by the testbed.

    Inheriting from `str` means each member behaves as a plain string in
    JSON output, while the Enum restricts the value to this fixed set —
    so a typo like "amdin" fails loudly instead of silently granting
    or denying access.
    """

    ADMIN = "admin"
    USER = "user"
    GUEST = "guest"


class User(BaseModel):
    """A full identity record, including the credential.

    This model is for INTERNAL use only. It must never be returned by an
    endpoint — see `PublicUser` for the safe, outward-facing version.
    """

    id: int = Field(description="Sequential, guessable identifier.")
    username: str = Field(description="Login name, unique across the testbed.")
    password: str = Field(description="Stored in plaintext by design; see note below.")
    role: Role = Field(description="Privilege level used by function-level checks.")
    full_name: str = Field(description="Display name.")


class PublicUser(BaseModel):
    """The safe projection of a `User` — identical, minus the credential.

    Endpoints declare this as their `response_model` so FastAPI strips any
    field not listed here before the response leaves the server.
    """

    id: int
    username: str
    role: Role
    full_name: str


class Document(BaseModel):
    """A protected resource owned by exactly one user.

    `owner_id` is the single field that separates a legitimate read from a
    BOLA violation. An endpoint that loads a Document by `id` without
    comparing `owner_id` to the caller is vulnerable by definition.
    """

    id: int = Field(description="Sequential, guessable identifier — enumerable on purpose.")
    owner_id: int = Field(description="`User.id` of the sole legitimate owner.")
    title: str = Field(description="Non-sensitive label.")
    classification: str = Field(description="Sensitivity label, e.g. 'confidential'.")
    content: str = Field(description="Sensitive body; its exposure is the evidence of a BOLA leak.")