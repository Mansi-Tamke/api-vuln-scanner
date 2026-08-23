"""Deliberately vulnerable endpoints.

Every flaw here is intentional and catalogued in the ground-truth
manifest (Step 1.9). Nothing in this file may be copied into production code.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from testbed.auth import get_current_user
from testbed.models import Document, PublicUser, User
from testbed.store import get_document, get_user_by_id, list_all_documents, USERS

router = APIRouter(prefix="/vulnerable", tags=["vulnerable"])


@router.get(
    "/documents/{document_id}",
    response_model=Document,
    operation_id="vuln_bola_get_document",
)
def vulnerable_get_document(
    document_id: int,
    current_user: User = Depends(get_current_user),
) -> Document:
    """VULNERABLE — Broken Object Level Authorization (OWASP API1:2023).

    The caller is authenticated, then the object is returned by id with NO
    comparison of `document.owner_id` against `current_user.id`. Any valid
    token can read any document by incrementing the identifier.
    """
    document = get_document(document_id)
    if document is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )
    return document


@router.get(
    "/admin/users",
    response_model=list[PublicUser],
    operation_id="vuln_bfla_list_users",
)
def vulnerable_list_all_users(
    current_user: User = Depends(get_current_user),
) -> list[PublicUser]:
    """VULNERABLE — Broken Function Level Authorization (OWASP API5:2023).

    An administrative function reachable by any authenticated caller. The
    path segment `/admin/` implies a privilege requirement that the code
    never enforces: `current_user.role` is accepted but never inspected.
    """
    return [
        PublicUser(id=u.id, username=u.username, role=u.role, full_name=u.full_name)
        for u in USERS
    ]


@router.delete(
    "/admin/documents/{document_id}",
    operation_id="vuln_bfla_delete_document",
)
def vulnerable_delete_document(
    document_id: int,
    current_user: User = Depends(get_current_user),
) -> dict[str, str | int]:
    """VULNERABLE — BFLA on a state-changing operation.

    A destructive admin function with no role check. Simulated: the record
    is not actually removed, so the testbed stays reproducible across runs
    without a restart.
    """
    document = get_document(document_id)
    if document is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )
    return {
        "deleted": document_id,
        "performed_by": current_user.username,
        "note": "simulated deletion; record retained for reproducibility",
    }