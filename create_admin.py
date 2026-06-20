from flask import Flask
from flask_bcrypt import Bcrypt

from models import db, User

app = Flask(__name__)

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"

db.init_app(app)

bcrypt = Bcrypt(app)

with app.app_context():

    existing = User.query.filter_by(
        username="admin"
    ).first()

    if existing:
        print("Admin already exists")

    else:

        admin = User(
            username="admin",
            password_hash=bcrypt.generate_password_hash(
                "Admin123!"
            ).decode("utf-8"),
            role="admin"
        )

        db.session.add(admin)
        db.session.commit()

        print("Admin created")