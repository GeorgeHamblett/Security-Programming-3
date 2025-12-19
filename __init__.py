from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from os import environ

db = SQLAlchemy()

def create_app():
    app = Flask(__name__)
    env = environ.get("FLASK_ENV", "development")
    if env == "production":
        app.config.from_object("config.ProductionConfig")
    else:
        app.config.from_object("config.DevelopmentConfig")
    db.init_app(app)

    @app.after_request
    def add_security_headers(response):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    from app.routes import main
    app.register_blueprint(main)

    with app.app_context():
        from app.models import User
        db.create_all()

        if not User.query.filter_by(username="admin@university.ac.uk").first():
            admin = User(
                username="admin@university.ac.uk",
                role="admin",
                bio=""
            )
            admin.set_password("Admin123!Admin123!")
            db.session.add(admin)

        if not User.query.filter_by(username="mod@university.ac.uk").first():
            moderator = User(
                username="mod@university.ac.uk",
                role="moderator",
                bio=""
            )
            moderator.set_password("Mod123!Mod123!")
            db.session.add(moderator)
        db.session.commit()
    return app