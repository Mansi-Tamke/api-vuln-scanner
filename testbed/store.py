"""In-memory data store for the testbed. Reset on every restart."""

from testbed.models import Document, Role, User

USERS: list[User] = [
    User(id=1, username="admin", password="admin123", role=Role.ADMIN, full_name="Admin Root"),
    User(id=2, username="alice", password="alice123", role=Role.USER, full_name="Alice Adams"),
    User(id=3, username="bob", password="bob123", role=Role.USER, full_name="Bob Brown"),
    User(id=4, username="guest", password="guest123", role=Role.GUEST, full_name="Guest Viewer"),
]

DOCUMENTS: list[Document] = [
    Document(id=101, owner_id=2, title="Alice Salary Slip", classification="confidential",
             content="Alice net pay: 92,400 INR. Account ****4417."),
    Document(id=102, owner_id=2, title="Alice Project Notes", classification="internal",
             content="Alice internal notes on the Q3 migration."),
    Document(id=103, owner_id=3, title="Bob Medical Record", classification="confidential",
             content="Bob diagnosis code E11.9. Prescribed metformin."),
    Document(id=104, owner_id=3, title="Bob Expense Report", classification="internal",
             content="Bob reimbursement claim: 14,250 INR."),
    Document(id=105, owner_id=1, title="Admin Audit Log", classification="restricted",
             content="Privileged audit trail for all testbed accounts."),
]


def get_user_by_username(username: str) -> User | None:
    return next((u for u in USERS if u.username == username), None)


def get_user_by_id(user_id: int) -> User | None:
    return next((u for u in USERS if u.id == user_id), None)


def get_document(document_id: int) -> Document | None:
    return next((d for d in DOCUMENTS if d.id == document_id), None)


def list_documents_for_owner(owner_id: int) -> list[Document]:
    return [d for d in DOCUMENTS if d.owner_id == owner_id]


def list_all_documents() -> list[Document]:
    return list(DOCUMENTS)