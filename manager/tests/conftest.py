import pytest

from app import create_app
from app.extensions import db


@pytest.fixture()
def app():
    flask_app = create_app("testing")
    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()
