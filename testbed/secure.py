"""Correctly-secured endpoints — the control group.

Each endpoint here mirrors a vulnerable twin in `vulnerable.py`, identical
in path shape, parameters and response model, differing ONLY in that the
authorization check is present. Any finding the scanner raises against
this file is a false positive by definition.
"""

from fastapi import APIRouter, Depends, HTTPException, status

from testbed.auth import get_current_user
from testbed.models import Document, PublicUser, Role, User
from testbed.store import get_document, USERS

router = APIRouter(prefix="/secure", tags=["secure"])


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Function-level authorization guard.

    Runs before the endpoint body and rejects any caller whose role is not
    ADMIN. Declaring it as a dependency means the check cannot be skipped
    by an early return or a forgotten branch inside the handler.
    """
    if current_user.role is not Role.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required",
        )
    return current_user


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


@router.get(
    "/admin/users",
    response_model=list[PublicUser],
    operation_id="secure_bfla_list_users",
)
def secure_list_all_users(
    current_user: User = Depends(require_admin),
) -> list[PublicUser]:
    """SECURE — function-level authorization enforced.

    Identical to its vulnerable twin except the dependency is
    `require_admin` rather than `get_current_user`. 403 is correct here:
    the function's existence is not secret, only its use is restricted.
    """
    return [
        PublicUser(id=u.id, username=u.username, role=u.role, full_name=u.full_name)
        for u in USERS
    ]


@router.delete(
    "/admin/documents/{document_id}",
    operation_id="secure_bfla_delete_document",
)
def secure_delete_document(
    document_id: int,
    current_user: User = Depends(require_admin),
) -> dict[str, str | int]:
    """SECURE — role enforced on a state-changing operation.

    Simulated deletion, matching the vulnerable twin, so the only
    behavioural difference between the pair is the authorization outcome.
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