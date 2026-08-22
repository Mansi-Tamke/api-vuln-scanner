"""Deliberately vulnerable endpoints.

Every flaw here is intentional and catalogued in the ground-truth
manifest (Step 1.9). Nothing in this file may be copied into production code.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from testbed.auth import get_current_user
from testbed.models import Document, User
from testbed.store import get_document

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