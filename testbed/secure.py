"""Correctly-secured endpoints — the control group.

Each endpoint here mirrors a vulnerable twin in `vulnerable.py`, identical
in path shape, parameters and response model, differing ONLY in that the
authorization check is present. Any finding the scanner raises against
this file is a false positive by definition.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from testbed.auth import get_current_user
from testbed.models import Document, User
from testbed.store import get_document

router = APIRouter(prefix="/secure", tags=["secure"])


@router.get(
    "/documents/{document_id}",
    response_model=Document,
    operation_id="secure_bola_get_document",
)
def secure_get_document(
    document_id: int,
    current_user: User = Depends(get_current_user),
) -> Document:
    """SECURE — object-level authorization enforced.

    Loads the object, then compares `document.owner_id` against the
    authenticated caller before returning anything. Returns 404 rather
    than 403 on an ownership mismatch so the response is indistinguishable
    from a non-existent id, denying the caller an enumeration oracle.
    """
    document = get_document(document_id)

    if document is None or document.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )

    return document