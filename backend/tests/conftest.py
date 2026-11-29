import os
import tempfile
import uuid
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Point database to isolated test SQLite file
TEST_DB_FILE = os.path.join(tempfile.gettempdir(), f"cyberwatch-tests-{uuid.uuid4().hex}.db")

from app.config import settings
settings.DATABASE_URL = f"sqlite:///{TEST_DB_FILE.replace(os.sep, '/') }"

from app.database import Base, get_db
from app.main import app
from app.models.user import User, UserRole
from app.services.auth import get_password_hash, create_access_token

test_engine = create_engine(settings.DATABASE_URL, connect_args={"check_same_thread": False})
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()
    if os.path.exists(TEST_DB_FILE):
        try:
            os.remove(TEST_DB_FILE)
        except PermissionError:
            # The app-level SQLAlchemy engine may retain a Windows file handle until process exit.
            pass

@pytest.fixture
def anyio_backend():
    return "asyncio"

@pytest.fixture
def db_session():
    session = TestSessionLocal()
    try:
        yield session
    finally:
        session.close()

@pytest.fixture
def client(db_session):
    from app.api.deps import _rate_limit_store
    _rate_limit_store.clear()
    def override_get_db():
        try:
            yield db_session
        finally:
            pass
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    _rate_limit_store.clear()

@pytest.fixture
def normal_user(db_session):
    existing = db_session.query(User).filter(User.email == "alice@example.com").first()
    if existing:
        return existing
    user = User(
        full_name="Alice User",
        email="alice@example.com",
        hashed_password=get_password_hash("SecretPassword123!"),
        role=UserRole.USER,
        is_active=True
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user

@pytest.fixture
def user_headers(normal_user):
    token = create_access_token(subject=normal_user.id, role=normal_user.role.value)
    return {"Authorization": f"Bearer {token}"}

@pytest.fixture
def admin_user(db_session):
    existing = db_session.query(User).filter(User.email == "admin_bob@example.com").first()
    if existing:
        return existing
    admin = User(
        full_name="Bob Admin",
        email="admin_bob@example.com",
        hashed_password=get_password_hash("AdminPass2026!"),
        role=UserRole.ADMIN,
        is_active=True
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin

@pytest.fixture
def admin_headers(admin_user):
    token = create_access_token(subject=admin_user.id, role=admin_user.role.value)
    return {"Authorization": f"Bearer {token}"}
