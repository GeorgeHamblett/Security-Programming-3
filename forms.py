import re
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Email, Length, ValidationError

BLACKLIST = [
    "Password123!",
    "Qwerty123!",
    "Adminadmin1@",
    "weLcome123!"
]

def strong_password(form, field):
    password = field.data

    if len(password) < 10:
        raise ValidationError("Password is too short")

    if not re.search(r"[A-Z]", password):
        raise ValidationError("Password must contain an uppercase letter")

    if not re.search(r"[0-9]", password):
        raise ValidationError("Password must contain a number")

    if not re.search(r"[^\w\s]", password):
        raise ValidationError("Password must contain a special character")

    if re.search(r"(.)\1\1", password):
        raise ValidationError("Password contains a repeated characters")

    for bad in BLACKLIST:
        if bad.lower() == password.lower():
            raise ValidationError("Password is too common")

class LoginForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[
            DataRequired(),
            Email(),
            Length(max=80)
        ]
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired()]
    )
    submit = SubmitField("Login")


class RegisterForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[
            DataRequired(),
            Email(),
            Length(max=80)
        ]
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(),
            strong_password
        ]
    )
    bio = TextAreaField(
        "Biography",
        validators=[
            DataRequired(),
            Length(max=1000)
        ]
    )
    submit = SubmitField("Register")

class ChangePasswordForm(FlaskForm):
    current_password = PasswordField(
        "Current password",
        validators=[DataRequired()]
    )
    new_password = PasswordField(
        "New password",
        validators=[
            DataRequired(),
            strong_password
        ]
    )
    submit = SubmitField("Change Password")
